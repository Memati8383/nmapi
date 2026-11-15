//! Static port-to-service table plus banner-based service identification. Every
//! field derived from a banner comes off the wire untrusted, so it is forced to a
//! single line and truncated before it reaches a `ServiceInfo`.

use crate::types::{Protocol, ServiceInfo, ServiceSource};

/// Compact IANA-style table for well-known ports. (port, service name)
pub const PORT_TABLE: &[(u16, &str)] = &[
    (7, "echo"),
    (9, "discard"),
    (13, "daytime"),
    (17, "qotd"),
    (19, "chargen"),
    (20, "ftp-data"),
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (37, "time"),
    (42, "nameserver"),
    (43, "whois"),
    (49, "tacacs"),
    (53, "domain"),
    (67, "bootps"),
    (68, "bootpc"),
    (69, "tftp"),
    (70, "gopher"),
    (79, "finger"),
    (80, "http"),
    (81, "hosts2-ns"),
    (88, "kerberos-sec"),
    (110, "pop3"),
    (111, "rpcbind"),
    (113, "ident"),
    (119, "nntp"),
    (123, "ntp"),
    (135, "msrpc"),
    (137, "netbios-ns"),
    (138, "netbios-dgm"),
    (139, "netbios-ssn"),
    (143, "imap"),
    (161, "snmp"),
    (162, "snmptrap"),
    (179, "bgp"),
    (199, "smux"),
    (389, "ldap"),
    (427, "svrloc"),
    (443, "https"),
    (444, "snpp"),
    (445, "microsoft-ds"),
    (465, "smtps"),
    (500, "isakmp"),
    (513, "login"),
    (514, "shell"),
    (515, "printer"),
    (520, "route"),
    (523, "db2"),
    (548, "afp"),
    (554, "rtsp"),
    (587, "submission"),
    (593, "http-rpc-epmap"),
    (623, "asf-rmcp"),
    (631, "ipp"),
    (636, "ldapssl"),
    (646, "ldp"),
    (873, "rsync"),
    (902, "vmware-auth"),
    (989, "ftps-data"),
    (990, "ftps"),
    (993, "imaps"),
    (995, "pop3s"),
    (1080, "socks"),
    (1194, "openvpn"),
    (1433, "ms-sql-s"),
    (1434, "ms-sql-m"),
    (1521, "oracle"),
    (1720, "h323hostcall"),
    (1723, "pptp"),
    (1755, "wms"),
    (1883, "mqtt"),
    (1900, "upnp"),
    (2049, "nfs"),
    (2121, "ftp"),
    (2375, "docker"),
    (2376, "docker-s"),
    (3000, "http"),
    (3128, "squid-http"),
    (3260, "iscsi"),
    (3306, "mysql"),
    (3389, "ms-wbt-server"),
    (3478, "stun"),
    (3690, "svn"),
    (4444, "krb524"),
    (4567, "http"),
    (5000, "http"),
    (5060, "sip"),
    (5061, "sips"),
    (5222, "xmpp-client"),
    (5269, "xmpp-server"),
    (5353, "mdns"),
    (5357, "wsdapi"),
    (5432, "postgresql"),
    (5555, "freeciv"),
    (5672, "amqp"),
    (5900, "vnc"),
    (5984, "httpd"),
    (6000, "x11"),
    (6379, "redis"),
    (6443, "https"),
    (6667, "irc"),
    (7000, "afs3-fileserver"),
    (7070, "realserver"),
    (8000, "http"),
    (8008, "http"),
    (8009, "ajp13"),
    (8080, "http-proxy"),
    (8081, "blackice-icecap"),
    (8086, "http"),
    (8088, "http"),
    (8090, "http"),
    (8123, "http"),
    (8200, "vault"),
    (8443, "https-alt"),
    (8888, "http"),
    (9000, "http"),
    (9042, "cassandra"),
    (9090, "http"),
    (9092, "kafka"),
    (9100, "jetdirect"),
    (9200, "elasticsearch"),
    (9418, "git"),
    (9999, "abyss"),
    (10000, "http"),
    (11211, "memcached"),
    (15672, "http"),
    (27017, "mongodb"),
    (27018, "mongodb"),
    (50000, "http"),
];

pub fn service_name(port: u16, _protocol: Protocol) -> Option<String> {
    PORT_TABLE
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, name)| (*name).to_string())
}

pub fn port_service(port: u16) -> Option<String> {
    service_name(port, Protocol::Tcp)
}

pub fn port_service_info(port: u16) -> Option<ServiceInfo> {
    Some(ServiceInfo {
        name: port_service(port),
        product: None,
        version: None,
        extrainfo: None,
        tunnel: None,
        cpe: Vec::new(),
        source: ServiceSource::PortTable,
    })
}

/// Identify a service from the first bytes the server sent us. Leading and
/// trailing NUL/whitespace are stripped before matching; returns `None` when no
/// pattern applies or the banner is empty after stripping.
pub fn guess_from_banner(port: u16, banner: &str) -> Option<ServiceInfo> {
    let mut info = guess_raw(port, banner)?;
    // Banner text is attacker-controlled: flatten control characters and cap the
    // length so nothing downstream renders escape sequences or unbounded text.
    for field in [&mut info.product, &mut info.version, &mut info.extrainfo] {
        *field = field
            .take()
            .map(|v| truncate_single_line(&v, 80))
            .filter(|v| !v.is_empty());
    }
    Some(info)
}

fn guess_raw(port: u16, banner: &str) -> Option<ServiceInfo> {
    let trimmed = banner.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    if lower.starts_with("ssh-") {
        let (product, version) = ssh_software(trimmed);
        return Some(ServiceInfo {
            name: Some("ssh".into()),
            product,
            version,
            extrainfo: None,
            tunnel: None,
            cpe: Vec::new(),
            source: ServiceSource::Banner,
        });
    }
    if lower.contains("server: ") && (lower.starts_with("http/") || lower.contains("http/1.")) {
        return Some(http_info(trimmed));
    }
    if lower.starts_with("http/") {
        return Some(http_info(trimmed));
    }
    if lower.starts_with("220 ") {
        if lower.contains("smtp") {
            return Some(ServiceInfo {
                name: Some("smtp".into()),
                product: Some(trimmed.trim_start_matches("220 ").to_string()),
                version: None,
                extrainfo: None,
                tunnel: None,
                cpe: Vec::new(),
                source: ServiceSource::Banner,
            });
        }
        if lower.contains("ftp") {
            return Some(ServiceInfo {
                name: Some("ftp".into()),
                product: Some(trimmed.trim_start_matches("220 ").to_string()),
                version: None,
                extrainfo: None,
                tunnel: None,
                cpe: Vec::new(),
                source: ServiceSource::Banner,
            });
        }
        let name = match port {
            21 | 2121 => "ftp",
            25 | 587 => "smtp",
            _ => return None,
        };
        return Some(ServiceInfo {
            name: Some(name.into()),
            product: None,
            version: None,
            extrainfo: Some(trimmed.chars().take(60).collect()),
            tunnel: None,
            cpe: Vec::new(),
            source: ServiceSource::Banner,
        });
    }
    if lower.starts_with("* ok") {
        return Some(ServiceInfo {
            name: Some("imap".into()),
            product: None,
            version: None,
            extrainfo: Some(trimmed.chars().take(60).collect()),
            tunnel: None,
            cpe: Vec::new(),
            source: ServiceSource::Banner,
        });
    }
    if lower.starts_with("+ok") {
        return Some(ServiceInfo {
            name: Some("pop3".into()),
            product: None,
            version: None,
            extrainfo: Some(trimmed.chars().take(60).collect()),
            tunnel: None,
            cpe: Vec::new(),
            source: ServiceSource::Banner,
        });
    }
    if lower.starts_with("* ") && lower.contains("imap") {
        return Some(ServiceInfo {
            name: Some("imap".into()),
            product: Some(trimmed.chars().take(60).collect()),
            version: None,
            extrainfo: None,
            tunnel: None,
            cpe: Vec::new(),
            source: ServiceSource::Banner,
        });
    }
    if lower.starts_with("rfbserver") || lower.contains("rfb 003.") {
        return Some(ServiceInfo {
            name: Some("vnc".into()),
            product: Some("VNC".into()),
            version: Some(
                lower
                    .split("rfb ")
                    .nth(1)
                    .map(|s| s.chars().take(8).collect::<String>())
                    .unwrap_or_default(),
            ),
            extrainfo: None,
            tunnel: None,
            cpe: Vec::new(),
            source: ServiceSource::Banner,
        });
    }
    if lower.starts_with("+pong") || (port == 6379 && lower.starts_with("-err")) {
        return Some(ServiceInfo {
            name: Some("redis".into()),
            product: None,
            version: None,
            extrainfo: Some(trimmed.chars().take(60).collect()),
            tunnel: None,
            cpe: Vec::new(),
            source: ServiceSource::Banner,
        });
    }
    if lower.contains("smtp ready") {
        return Some(ServiceInfo {
            name: Some("smtp".into()),
            product: None,
            version: None,
            extrainfo: None,
            tunnel: None,
            cpe: Vec::new(),
            source: ServiceSource::Banner,
        });
    }
    None
}

/// MySQL greeting: 3-byte length, sequence id 0, protocol 10, then the server
/// version as a NUL-terminated string. The signature check at bytes 3..5 is what
/// distinguishes it from arbitrary binary, so callers do not need their own.
pub fn mysql_greeting(raw: &[u8]) -> Option<ServiceInfo> {
    if raw.get(3..5) != Some(&[0, 10][..]) {
        return None;
    }
    let rest = &raw[5..];
    let end = rest.iter().position(|&b| b == 0)?;
    Some(ServiceInfo {
        name: Some("mysql".into()),
        product: Some("MySQL".into()),
        version: Some(truncate_single_line(
            &String::from_utf8_lossy(&rest[..end]),
            60,
        )),
        extrainfo: None,
        tunnel: None,
        cpe: Vec::new(),
        source: ServiceSource::Banner,
    })
}

/// "SSH-2.0-OpenSSH_9.6p1 Ubuntu" -> ("OpenSSH", "9.6p1"). The software string
/// after the second `-` is all we trust; the trailing comment is discarded.
fn ssh_software(banner: &str) -> (Option<String>, Option<String>) {
    let software = banner
        .splitn(3, '-')
        .nth(2)
        .and_then(|s| s.split_whitespace().next())
        .unwrap_or("");
    match software.split_once('_') {
        Some((p, v)) => (Some(p.into()), Some(v.into())),
        None => (Some(software.into()), None),
    }
}

fn http_info(head: &str) -> ServiceInfo {
    let mut product = None;
    let mut version = None;
    if let Some(server_line) = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("server:"))
    {
        let server = server_line
            .split_once(':')
            .map(|(_, v)| v.trim())
            .unwrap_or("");
        if !server.is_empty() {
            product = Some(server.to_string());
        }
    }
    if product.is_none() {
        // "HTTP/1.1 200 OK" -> just call it an httpd.
        product = Some("httpd".into());
    }
    let first_line = head.lines().next().unwrap_or("");
    if first_line.starts_with("HTTP/") {
        version = None;
    }
    ServiceInfo {
        name: Some("http".into()),
        product,
        version,
        extrainfo: None,
        tunnel: None,
        cpe: Vec::new(),
        source: ServiceSource::Banner,
    }
}

/// Flatten to one line and cap the result. Control characters become spaces and
/// whitespace runs collapse; when the text is cut, `…` is appended, so the return
/// value can be `max_chars + 1` characters long.
pub fn truncate_single_line(input: &str, max_chars: usize) -> String {
    let flat: String = input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if flat.chars().count() > max_chars {
        let mut s: String = flat.chars().take(max_chars).collect();
        s.push('…');
        s
    } else {
        flat
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_common_banners() {
        assert_eq!(
            guess_from_banner(22, "SSH-2.0-OpenSSH_9.6p1")
                .unwrap()
                .name
                .as_deref(),
            Some("ssh")
        );
        let http = guess_from_banner(80, "HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n\r\n").unwrap();
        assert_eq!(http.name.as_deref(), Some("http"));
        assert_eq!(http.product.as_deref(), Some("nginx/1.25"));
        let _ = Protocol::Tcp;
    }

    #[test]
    fn parses_ssh_and_sanitizes() {
        let s = guess_from_banner(22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu").unwrap();
        assert_eq!(s.product.as_deref(), Some("OpenSSH"));
        assert_eq!(s.version.as_deref(), Some("9.6p1"));
        assert!(guess_from_banner(9999, "220 hello").is_none());
        assert!(guess_from_banner(9999, "-ERR no").is_none());
        let m = mysql_greeting(b"\x10\0\0\0\x0a8\x1b[31m\nX\0").unwrap();
        assert!(!m.version.unwrap().chars().any(char::is_control));
    }

    #[test]
    fn port_table_has_names() {
        assert_eq!(port_service(443).as_deref(), Some("https"));
        assert_eq!(port_service(65000), None);
    }
}
