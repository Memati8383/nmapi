//! Reverse DNS (PTR) lookup used to fill in hostnames. The lookup blocks and is
//! not cancellable, so a slow resolver is abandoned by the timeout, not stopped:
//! the thread stays busy until the OS call returns.

use std::net::IpAddr;
use std::time::Duration;

/// Returns `None` when there is no PTR record, the resolver does not answer inside
/// `timeout_ms`, or the platform call fails. `timeout_ms` is clamped to 100..=5000
/// so one dead resolver cannot pin a blocking thread for the whole scan.
pub async fn reverse_lookup(ip: IpAddr, timeout_ms: u64) -> Option<String> {
    let timeout = Duration::from_millis(timeout_ms.clamp(100, 5000));
    match tokio::time::timeout(
        timeout,
        tokio::task::spawn_blocking(move || platform_reverse(ip)),
    )
    .await
    {
        Ok(Ok(value)) => value,
        _ => None,
    }
}

#[cfg(windows)]
fn platform_reverse(ip: IpAddr) -> Option<String> {
    use std::ffi::CStr;
    use std::os::raw::{c_char, c_int};

    // Hand-rolled sockaddr layouts instead of a winsock crate; the field order and
    // types must match the Win32 ABI exactly or getnameinfo reads a bogus family.
    #[repr(C)]
    struct SockAddrIn {
        family: u16,
        port: u16,
        addr: [u8; 4],
        zero: [u8; 8],
    }

    #[repr(C)]
    struct SockAddrIn6 {
        family: u16,
        port: u16,
        flowinfo: u32,
        addr: [u8; 16],
        scope_id: u32,
    }

    #[link(name = "ws2_32")]
    extern "system" {
        fn getnameinfo(
            sa: *const u8,
            salen: c_int,
            host: *mut c_char,
            hostlen: u32,
            serv: *mut c_char,
            servlen: u32,
            flags: c_int,
        ) -> c_int;
        fn WSAStartup(version: u16, data: *mut u8) -> c_int;
    }

    // NI_NAMEREQD makes getnameinfo fail instead of echoing the numeric address,
    // so a non-zero return already means "no PTR record".
    const NI_NAMEREQD: c_int = 0x04;
    const NI_MAXHOST: usize = 1025;

    // Winsock must be initialised before name resolution. Repeated calls are harmless
    // and WSACleanup is skipped because the process outlives the runtime. The error
    // code is ignored: a failed startup leaves getnameinfo returning non-zero.
    let mut data = [0u8; 408];
    // SAFETY: `data` is a live, writable 408-byte buffer, the documented size of
    // WSADATA, and WSAStartup writes nothing beyond it.
    unsafe {
        WSAStartup(0x0202, data.as_mut_ptr());
    }

    let mut buf = [0u8; NI_MAXHOST];
    let result = match ip {
        IpAddr::V4(v4) => {
            let sa = SockAddrIn {
                family: 2, // AF_INET, the Windows value
                port: 0,
                addr: v4.octets(),
                zero: [0; 8],
            };
            // SAFETY: `sa` is a live SockAddrIn passed with its own size, and `buf`
            // holds NI_MAXHOST bytes as declared to the callee.
            unsafe {
                getnameinfo(
                    &sa as *const _ as *const u8,
                    std::mem::size_of::<SockAddrIn>() as c_int,
                    buf.as_mut_ptr() as *mut c_char,
                    NI_MAXHOST as u32,
                    std::ptr::null_mut(),
                    0,
                    NI_NAMEREQD,
                )
            }
        }
        IpAddr::V6(v6) => {
            let sa = SockAddrIn6 {
                family: 23, // AF_INET6; 23, not the 10 used on BSD
                port: 0,
                flowinfo: 0,
                addr: v6.octets(),
                scope_id: 0,
            };
            // SAFETY: same contract as the IPv4 arm, with SockAddrIn6 and its size.
            unsafe {
                getnameinfo(
                    &sa as *const _ as *const u8,
                    std::mem::size_of::<SockAddrIn6>() as c_int,
                    buf.as_mut_ptr() as *mut c_char,
                    NI_MAXHOST as u32,
                    std::ptr::null_mut(),
                    0,
                    NI_NAMEREQD,
                )
            }
        }
    };

    if result != 0 {
        return None;
    }
    // SAFETY: getnameinfo returned 0, so it wrote a NUL-terminated name into `buf`
    // that the borrow cannot outlive.
    let name = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }
        .to_string_lossy()
        .to_string();
    // Belt and braces: some resolvers resolve an address to its own numeric form
    // (hosts entries, mDNS), which is not a name worth showing.
    if name.is_empty() || name == ip.to_string() {
        None
    } else {
        Some(name)
    }
}

#[cfg(not(windows))]
/// Same numeric-echo filter as on Windows; `lookup_addr` runs getnameinfo for us.
fn platform_reverse(ip: IpAddr) -> Option<String> {
    dns_lookup::lookup_addr(&ip)
        .ok()
        .filter(|name| *name != ip.to_string())
}
