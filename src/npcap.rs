//! Npcap-backed SYN scan via a dynamically loaded `wpcap.dll`: sends Ethernet +
//! IPv4 + TCP frames and reads the SYN/ACK or RST replies. Constraint: no compile-time
//! dependency, so every entry point fails cleanly when Npcap is absent.

#![cfg(windows)]
#![allow(unused_unsafe)]

use std::net::Ipv4Addr;

use crate::synscan::{build_syn, parse_response, SynResult};
use crate::types::PortState;

// Mirrors pcap_if_t from pcap/pcap.h; field order and pointer types must match.
#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut u8,
    description: *mut u8,
    addresses: *mut PcapAddr,
    flags: u32,
}

// Mirrors pcap_addr_t; addr/netmask/broadaddr/dstaddr point to sockaddr.
#[repr(C)]
struct PcapAddr {
    next: *mut PcapAddr,
    addr: *mut u8,
    netmask: *mut u8,
    broadaddr: *mut u8,
    dstaddr: *mut u8,
}

// Mirrors struct pcap_pkthdr; timeval is two 32-bit fields on Windows.
#[repr(C)]
struct PcapPkthdr {
    ts_sec: i32,
    ts_usec: i32,
    caplen: u32,
    len: u32,
}

// Mirrors IP_ADAPTER_INFO from iptypes.h; do not reorder.
#[repr(C)]
struct IpAdapterInfo {
    next: *mut IpAdapterInfo,
    combo_index: u32,
    adapter_name: [u8; 260],
    description: [u8; 132],
    address_length: u32,
    address: [u8; 8],
    index: u32,
    type_: u32,
    dhcp_enabled: u32,
    current_ip_address: *mut u8,
    ip_address_list: IpAddrString,
    gateway_list: IpAddrString,
    dhcp_server: IpAddrString,
    have_wins: i32,
    primary_wins: IpAddrString,
    secondary_wins: IpAddrString,
    lease_obtained: i64,
    lease_expires: i64,
}

// Mirrors IP_ADDR_STRING.
#[repr(C)]
struct IpAddrString {
    next: *mut IpAddrString,
    ip_address: [u8; 16],
    ip_mask: [u8; 16],
    context: u32,
}

// Mirrors MIB_IPFORWARDROW from iphlpapi.h; GetBestRoute fills this in.
#[repr(C)]
struct MibIpforwardRow {
    dest: u32,
    mask: u32,
    policy: u32,
    next_hop: u32,
    if_index: u32,
    type_: u32,
    proto: u32,
    age: u32,
    next_hop_as: u32,
    metric1: u32,
    metric2: u32,
    metric3: u32,
    metric4: u32,
    metric5: u32,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn SendARP(dest: u32, src: u32, mac: *mut u8, mac_len: *mut u32) -> u32;
    fn GetBestRoute(dest: u32, source: u32, row: *mut MibIpforwardRow) -> u32;
    fn GetAdaptersInfo(info: *mut IpAdapterInfo, size: *mut u32) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut core::ffi::c_void;
    fn GetProcAddress(module: *mut core::ffi::c_void, name: *const u8) -> *mut core::ffi::c_void;
}

type PcapT = *mut core::ffi::c_void;

struct Fns {
    findalldevs: extern "system" fn(*mut *mut PcapIf, *mut u8) -> i32,
    freealldevs: extern "system" fn(*mut PcapIf),
    open_live: extern "system" fn(*const u8, i32, i32, i32, *mut u8) -> PcapT,
    next_ex: extern "system" fn(PcapT, *mut *mut PcapPkthdr, *mut *mut u8) -> i32,
    sendpacket: extern "system" fn(PcapT, *const u8, i32) -> i32,
    close: extern "system" fn(PcapT),
    datalink: extern "system" fn(PcapT) -> i32,
    geterr: extern "system" fn(PcapT) -> *const u8,
}

#[allow(clippy::missing_transmute_annotations)]
fn load() -> Option<Fns> {
    let wide: Vec<u16> = "wpcap.dll".encode_utf16().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated UTF-16 and outlives the call; LoadLibraryW
    // returns null on failure instead of trapping.
    let module = unsafe { LoadLibraryW(wide.as_ptr()) };
    if module.is_null() {
        return None;
    }
    // The module handle is leaked on purpose: the resolved pointers stay valid
    // only while wpcap.dll remains mapped.
    // SAFETY: GetProcAddress returns null or a valid symbol pointer for the
    // exported name; every pointer is null-checked before being transmuted to the
    // matching `extern "system"` signature.
    unsafe {
        let proc = |name: &str| -> *mut core::ffi::c_void {
            let mut raw = name.as_bytes().to_vec();
            raw.push(0);
            GetProcAddress(module, raw.as_ptr())
        };
        let f = |p: *mut core::ffi::c_void| p;
        let findalldevs = f(proc("pcap_findalldevs"));
        let freealldevs = f(proc("pcap_freealldevs"));
        let open_live = f(proc("pcap_open_live"));
        let next_ex = f(proc("pcap_next_ex"));
        let sendpacket = f(proc("pcap_sendpacket"));
        let close = f(proc("pcap_close"));
        let datalink = f(proc("pcap_datalink"));
        let geterr = f(proc("pcap_geterr"));
        if findalldevs.is_null()
            || freealldevs.is_null()
            || open_live.is_null()
            || next_ex.is_null()
            || sendpacket.is_null()
            || close.is_null()
            || datalink.is_null()
            || geterr.is_null()
        {
            return None;
        }
        // SAFETY: all eight pointers were checked non-null above and each
        // transmute matches the corresponding pcap C prototype in `Fns`.
        Some(Fns {
            findalldevs: std::mem::transmute(findalldevs),
            freealldevs: std::mem::transmute(freealldevs),
            open_live: std::mem::transmute(open_live),
            next_ex: std::mem::transmute(next_ex),
            sendpacket: std::mem::transmute(sendpacket),
            close: std::mem::transmute(close),
            datalink: std::mem::transmute(datalink),
            geterr: std::mem::transmute(geterr),
        })
    }
}

pub fn available() -> bool {
    load().is_some()
}

/// Pick the local IPv4 address the OS would use to reach `dst`.
fn local_ipv4_for(dst: Ipv4Addr) -> Option<Ipv4Addr> {
    // A connected UDP socket performs the route lookup without sending anything,
    // which is how to ask the OS which source address it would pick.
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect(std::net::SocketAddr::from((dst, 9))).ok()?;
    match sock.local_addr().ok()? {
        std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
        _ => None,
    }
}

// Win32 in_addr keeps the address bytes in network order inside a 32-bit integer,
// so reinterpreting octets in native order preserves the byte layout that
// SendARP and GetBestRoute expect.
fn u32_of(ip: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(ip.octets())
}

fn ip_of_u32(value: u32) -> Ipv4Addr {
    Ipv4Addr::from(value.to_ne_bytes())
}

/// Pick the Npcap device whose IPv4 address equals `local`, and read its name.
fn find_device(fns: &Fns, local: Ipv4Addr) -> Result<Vec<u8>, String> {
    // SAFETY: `head` is a valid out-pointer and `errbuf` is PCAP_ERRBUF_SIZE
    // (256) bytes as pcap_findalldevs expects; the returned list is released with
    // pcap_freealldevs on every path out of the loop, and every node is checked
    // non-null before it is dereferenced.
    unsafe {
        let mut head: *mut PcapIf = std::ptr::null_mut();
        let mut errbuf = [0u8; 256];
        if (fns.findalldevs)(&mut head, errbuf.as_mut_ptr()) != 0 {
            return Err("Npcap aygıt listesi alınamadı".into());
        }
        let mut chosen: Option<Vec<u8>> = None;
        let mut cursor = head;
        while !cursor.is_null() {
            let dev = &*cursor;
            let mut addr = dev.addresses;
            while !addr.is_null() {
                let a = &*addr;
                if !a.addr.is_null() {
                    // A pcap address is a sockaddr: the family is the leading u16,
                    // and for AF_INET (2) the 4-byte IPv4 address starts at offset 4.
                    let family = *(a.addr as *const u16);
                    if family == 2 {
                        let octets = std::slice::from_raw_parts(a.addr.add(4), 4);
                        if octets == local.octets() {
                            let mut name = Vec::new();
                            let mut p = dev.name;
                            while !p.is_null() && *p != 0 {
                                name.push(*p);
                                p = p.add(1);
                            }
                            name.push(0);
                            chosen = Some(name);
                            break;
                        }
                    }
                }
                addr = a.next;
            }
            if chosen.is_some() {
                break;
            }
            cursor = dev.next;
        }
        (fns.freealldevs)(head);
        chosen.ok_or_else(|| format!("Npcap aygıtı bulunamadı ({local})"))
    }
}

/// Local MAC and interface index for the adapter that owns `local`.
fn local_mac(local: Ipv4Addr) -> Result<([u8; 6], u32), String> {
    // SAFETY: every call passes a pointer valid for the duration of the call: the
    // null query only sizes the buffer, the second call writes into a zeroed
    // buffer at least that large, and the returned linked list is walked only
    // while the current node pointer is non-null. The struct mirrors
    // IP_ADAPTER_INFO field for field.
    unsafe {
        let mut size = 0u32;
        // First call fails with ERROR_INSUFFICIENT_BUFFER and reports the byte
        // count in `size`.
        GetAdaptersInfo(std::ptr::null_mut(), &mut size);
        if size == 0 {
            return Err("adaptör bilgisi alınamadı".into());
        }
        let mut buf = vec![0u8; size as usize + 64];
        let rc = GetAdaptersInfo(buf.as_mut_ptr() as *mut IpAdapterInfo, &mut size);
        if rc != 0 {
            return Err(format!("GetAdaptersInfo hatası {rc}"));
        }
        let mut info = buf.as_ptr() as *const IpAdapterInfo;
        while !info.is_null() {
            let a = &*info;
            let mut ips = &a.ip_address_list as *const IpAddrString;
            while !ips.is_null() {
                let entry = &*ips;
                // ip_address holds a NUL-terminated dotted-quad string in a 16-byte field.
                let text = std::ffi::CStr::from_ptr(entry.ip_address.as_ptr() as *const i8)
                    .to_string_lossy();
                if text.parse::<Ipv4Addr>().ok() == Some(local) {
                    let mut mac = [0u8; 6];
                    let len = a.address_length.min(6) as usize;
                    mac[..len].copy_from_slice(&a.address[..len]);
                    return Ok((mac, a.index));
                }
                ips = entry.next;
            }
            info = a.next;
        }
    }
    Err("yerel adaptör kaydı bulunamadı".into())
}

/// MAC of the next hop for `dst` (the destination itself or the gateway).
fn next_hop_mac(dst: Ipv4Addr) -> Result<[u8; 6], String> {
    // SAFETY: `row` and `mac` are stack buffers of the exact expected sizes;
    // GetBestRoute fills a MIB_IPFORWARDROW and SendARP writes at most `len`
    // bytes, where `len` is set to the 8-byte buffer capacity before the call.
    unsafe {
        let mut row: MibIpforwardRow = std::mem::zeroed();
        let mut hop = dst;
        // Route lookup first: for off-subnet targets ARP only resolves the gateway.
        if GetBestRoute(u32_of(dst), 0, &mut row) == 0 && row.next_hop != 0 {
            hop = ip_of_u32(row.next_hop);
        }
        let mut mac = [0u8; 8];
        let mut len = 6u32;
        let rc = SendARP(u32_of(hop), 0, mac.as_mut_ptr(), &mut len);
        if rc != 0 || len < 6 {
            return Err(format!("SendARP({hop}) hatası {rc}"));
        }
        Ok([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]])
    }
}

fn ascii(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim_end_matches('\0')
        .to_string()
}

/// Run a SYN scan through Npcap. Blocking; returns one entry per port in the
/// order given, with unanswered ports left as `Filtered`. The chosen adapter
/// must be Ethernet (DLT_EN10MB), since the frame builder hard-codes Ethernet.
pub fn syn_scan_pcap(
    host: Ipv4Addr,
    ports: &[u16],
    timeout_ms: u64,
) -> Result<Vec<SynResult>, String> {
    let fns = load().ok_or_else(|| "Npcap (wpcap.dll) yüklü değil".to_string())?;
    if ports.is_empty() {
        return Ok(Vec::new());
    }
    let local = local_ipv4_for(host).ok_or_else(|| "yerel IPv4 adresi bulunamadı".to_string())?;
    let device = find_device(&fns, local)?;
    let (src_mac, _index) = local_mac(local)?;
    let dst_mac = next_hop_mac(host)?;

    let mut errbuf = [0u8; 256];
    // snaplen 65535, promiscuity 0, 1 ms read timeout so next_ex returns promptly.
    // SAFETY: `device` is a NUL-terminated name from pcap_findalldevs, `errbuf` is
    // PCAP_ERRBUF_SIZE (256) bytes, and open_live reports failure by returning null.
    let handle = unsafe { (fns.open_live)(device.as_ptr(), 65535, 0, 1, errbuf.as_mut_ptr()) };
    if handle.is_null() {
        return Err(format!("pcap_open_live: {}", ascii(&errbuf)));
    }
    // SAFETY: `handle` is a non-null pcap handle just returned by open_live.
    let link = unsafe { (fns.datalink)(handle) };
    // 1 is DLT_EN10MB; the frame built below assumes a 14-byte Ethernet header.
    if link != 1 {
        // SAFETY: closing the handle we just opened; it is not used afterwards.
        unsafe { (fns.close)(handle) };
        return Err(format!("desteklenmeyen bağlantı katmanı ({link})"));
    }

    let mut states = vec![PortState::Filtered; ports.len()];
    let index_of: std::collections::HashMap<u16, usize> =
        ports.iter().enumerate().map(|(i, p)| (*p, i)).collect();
    let mut answered = vec![false; ports.len()];
    let mut remaining = 0usize;

    // 0x4d4150 is "MAP" in ASCII; the counter also seeds the source port so
    // probes do not all leave from one fixed ephemeral port. Replies are matched
    // on the remote source port, which is always the port we sent the SYN to.
    let mut seq: u32 = 0x4d41_5000;
    for &port in ports {
        seq = seq.wrapping_add(1);
        let sport = 40000 + (seq & 0x7fff) as u16;
        let ip_tcp = build_syn(local, host, sport, port, seq);
        // 14-byte Ethernet header: dst MAC, src MAC, EtherType 0x0800 (IPv4).
        let mut frame = Vec::with_capacity(14 + ip_tcp.len());
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&[0x08, 0x00]);
        frame.extend_from_slice(&ip_tcp);
        // SAFETY: `handle` is open and the frame slice is live for the call.
        let rc = unsafe { (fns.sendpacket)(handle, frame.as_ptr(), frame.len() as i32) };
        if rc != 0 {
            // SAFETY: the handle is still open here; pcap_geterr returns a pointer
            // into its internal error buffer, or null.
            let msg = unsafe { (fns.geterr)(handle) };
            let text = if msg.is_null() {
                String::new()
            } else {
                // SAFETY: the internal error buffer is PCAP_ERRBUF_SIZE (256) bytes,
                // so reading 200 of them is in bounds; `ascii` trims the tail.
                ascii(unsafe { std::slice::from_raw_parts(msg, 200) })
            };
            // SAFETY: closing the handle on the error path; nothing uses it after.
            unsafe { (fns.close)(handle) };
            return Err(format!("pcap_sendpacket: {text}"));
        }
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    while std::time::Instant::now() < deadline && remaining < ports.len() {
        let mut header: *mut PcapPkthdr = std::ptr::null_mut();
        let mut data: *mut u8 = std::ptr::null_mut();
        // SAFETY: `header` and `data` are valid out-pointers into this stack frame,
        // and the handle is open for the whole loop.
        let rc = unsafe { (fns.next_ex)(handle, &mut header, &mut data) };
        if rc == 0 {
            continue; // read timeout, poll again
        }
        if rc < 0 {
            break;
        }
        if header.is_null() || data.is_null() {
            continue;
        }
        // SAFETY: header is non-null, so the packet header filled in by next_ex is readable.
        let caplen = unsafe { (*header).caplen as usize };
        if caplen < 14 + 20 {
            continue;
        }
        // SAFETY: data is non-null and next_ex guarantees `caplen` valid bytes; they
        // stay valid only until the next next_ex call, and `frame` is fully parsed
        // before this loop iterates again.
        let frame = unsafe { std::slice::from_raw_parts(data, caplen) };
        // Ethernet only (enforced by the datalink check above); skip the 14-byte header.
        if let Some((src_ip, sport, _dport, flags)) = parse_response(&frame[14..]) {
            if src_ip != host {
                continue;
            }
            if let Some(&idx) = index_of.get(&sport) {
                if answered[idx] {
                    continue;
                }
                // 0x12 = SYN+ACK -> open; 0x04 = RST -> closed; anything else is ignored.
                if flags & 0x12 == 0x12 {
                    states[idx] = PortState::Open;
                    answered[idx] = true;
                    remaining += 1;
                } else if flags & 0x04 != 0 {
                    states[idx] = PortState::Closed;
                    answered[idx] = true;
                    remaining += 1;
                }
            }
        }
    }

    // SAFETY: the capture loop is finished with the handle; nothing uses it after.
    unsafe { (fns.close)(handle) };
    Ok(ports
        .iter()
        .enumerate()
        .map(|(i, &port)| SynResult {
            port,
            state: states[i],
        })
        .collect())
}
