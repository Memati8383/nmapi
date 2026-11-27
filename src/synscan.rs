//! SYN (half-open) scan: IPv4+TCP packet construction and reply classification,
//! plus a scan entry point that delegates to the Npcap backend on Windows.
//! Constraint: IPv4 only, blocking, and non-Windows builds always return an error.

use std::net::{IpAddr, Ipv4Addr};

use crate::types::PortState;

pub fn supported() -> bool {
    cfg!(windows)
}

pub fn unavailable_message() -> String {
    if cfg!(windows) {
        "SYN taraması için Npcap kurulu olmalı (wpcap.dll bulunamadı)".to_string()
    } else {
        "SYN taraması bu platformda desteklenmiyor (Windows + Npcap gerekli)".to_string()
    }
}

/// Ones-complement internet checksum over `data`; callers write the result
/// big-endian. A valid IPv4 header sums to zero with its checksum filled in.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a complete IPv4 + TCP SYN packet (20 + 20 bytes). No TCP options, so
/// the data offset is 5 words; both checksums are filled in. Returns the IPv4
/// header followed by the TCP segment, ready for Ethernet framing.
pub fn build_syn(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: u32) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20);
    tcp.extend_from_slice(&sport.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&0u32.to_be_bytes()); // ack
    tcp.push(0x50); // data offset 5 words
    tcp.push(0x02); // SYN
    tcp.extend_from_slice(&64240u16.to_be_bytes()); // window: typical Linux-scale receive window
    tcp.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    tcp.extend_from_slice(&0u16.to_be_bytes()); // urgent

    // TCP checksum covers the pseudo header: src, dst, zero, protocol 6, TCP length.
    let mut pseudo = Vec::with_capacity(12 + 20);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let tcp_sum = checksum(&pseudo);
    tcp[16..18].copy_from_slice(&tcp_sum.to_be_bytes());

    let total_len = (20 + tcp.len()) as u16;
    // IPv4 header: 0x45 is version 4 + IHL 5 (20 bytes), DF set (0x4000), TTL 64,
    // protocol 6 (TCP); the ID is a fixed placeholder.
    let mut ip = Vec::with_capacity(20);
    ip.push(0x45);
    ip.push(0x00);
    ip.extend_from_slice(&total_len.to_be_bytes());
    ip.extend_from_slice(&0x1234u16.to_be_bytes()); // id
    ip.extend_from_slice(&0x4000u16.to_be_bytes()); // don't fragment
    ip.push(64); // TTL
    ip.push(6); // TCP
    ip.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    let ip_sum = checksum(&ip);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    ip.extend_from_slice(&tcp);
    ip
}

/// Parse an IPv4 packet carrying TCP and return (src_ip, src_port, dst_port, flags).
/// Validates the IP version, IHL, IP total length and TCP data offset; returns
/// `None` for truncated or non-IPv4/TCP input. Checksums are not verified.
pub fn parse_response(buf: &[u8]) -> Option<(Ipv4Addr, u16, u16, u8)> {
    if buf.len() < 20 || (buf[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((buf[0] & 0x0f) as usize) * 4;
    if ihl < 20 || buf.len() < ihl + 20 || buf[9] != 6 {
        return None;
    }
    let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let effective = total_len.min(buf.len());
    if effective < ihl + 20 {
        return None;
    }
    let src_ip = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
    let tcp = &buf[ihl..];
    let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
    let data_offset = ((tcp[12] >> 4) as usize) * 4;
    if data_offset < 20 {
        return None;
    }
    Some((src_ip, sport, dport, tcp[13]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SynResult {
    pub port: u16,
    pub state: PortState,
}

/// Run one SYN scan against `host`. Returns one entry per requested port, in
/// request order. Blocking and IPv4-only; on Windows this needs Npcap and
/// Administrator rights, on other platforms it returns an error.
pub fn syn_scan(host: Ipv4Addr, ports: &[u16], timeout_ms: u64) -> Result<Vec<SynResult>, String> {
    #[cfg(windows)]
    {
        crate::npcap::syn_scan_pcap(host, ports, timeout_ms)
    }
    #[cfg(not(windows))]
    {
        let _ = (host, ports, timeout_ms);
        Err(unavailable_message())
    }
}

/// Dispatch an IP target to the SYN scanner. Only IPv4 is supported; IPv6
/// targets return an error instead of silently scanning nothing.
pub fn syn_scan_ip(host: IpAddr, ports: &[u16], timeout_ms: u64) -> Result<Vec<SynResult>, String> {
    match host {
        IpAddr::V4(v4) => syn_scan(v4, ports, timeout_ms),
        IpAddr::V6(_) => Err("SYN taraması yalnızca IPv4 hedefleri destekler".into()),
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn syn_scan(
        _host: Ipv4Addr,
        _ports: &[u16],
        _timeout_ms: u64,
    ) -> Result<Vec<SynResult>, String> {
        Err(unavailable_message())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_matches_known_vector() {
        // IPv4 header from a well-known example; checksum of its header = 0xb861.
        let hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(checksum(&hdr), 0);
        let mut without = hdr;
        without[10] = 0;
        without[11] = 0;
        assert_eq!(checksum(&without), 0xb861);
    }

    #[test]
    fn syn_packet_has_valid_headers() {
        let pkt = build_syn(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(192, 168, 1, 20),
            44000,
            443,
            0x11223344,
        );
        assert_eq!(pkt.len(), 40);
        assert_eq!(pkt[0], 0x45);
        assert_eq!(pkt[9], 6);
        // TCP flags byte at IP(20) + TCP flags offset(13) = 33.
        assert_eq!(pkt[33], 0x02);
        assert_eq!(&pkt[20..22], &44000u16.to_be_bytes());
        assert_eq!(&pkt[22..24], &443u16.to_be_bytes());
        // Recompute IP checksum over the header: should read as zero.
        assert_eq!(checksum(&pkt[..20]), 0);
    }

    #[test]
    fn parses_syn_ack_and_rst() {
        let mut pkt = build_syn(
            Ipv4Addr::new(10, 0, 0, 5),
            Ipv4Addr::new(10, 0, 0, 1),
            80,
            40001,
            1,
        );
        pkt[33] = 0x12;
        let parsed = parse_response(&pkt).unwrap();
        assert_eq!(parsed.0, Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(parsed.1, 80);
        assert_eq!(parsed.2, 40001);
        assert_eq!(parsed.3 & 0x12, 0x12);
        pkt[33] = 0x04; // RST
        assert_eq!(parse_response(&pkt).unwrap().3 & 0x04, 0x04);
        assert!(parse_response(&[0u8; 5]).is_none());
    }

    #[test]
    fn unsupported_report_is_clear() {
        // Without Npcap/Administrator this must return a message, never panic.
        if let Err(e) = syn_scan(Ipv4Addr::LOCALHOST, &[80], 200) {
            assert!(!e.is_empty());
        }
    }
}
