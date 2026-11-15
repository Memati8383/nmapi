//! Parses the port part of a scan request: lists, ranges, service names and the
//! `top100`/`top1000` keywords, with optional `T:`/`U:` prefixes. A prefixed
//! token whose protocol is disabled is an error, never a silent drop.

use std::collections::BTreeSet;

use crate::services::PORT_TABLE;
use crate::types::Protocol;

/// Ceiling on how many ports one expression may produce; checked per set and
/// again on the tcp+udp total.
pub const MAX_PORTS: usize = 65_535;

// Shortlist behind the "top100" keyword; common_ports() folds it into top1000.
const TOP_100: &[u16] = &[
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143,
    144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190,
    5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443,
    8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
];

/// Per-protocol port selection produced from one expression. Both vectors are
/// sorted and deduplicated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortPlan {
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
}

impl PortPlan {
    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }

    pub fn total(&self) -> usize {
        self.tcp.len() + self.udp.len()
    }
}

/// Parse a port expression such as "22,80", "1-1024", "top100", service names,
/// and per-protocol qualifiers ("T:80 U:53"). Unqualified tokens apply to every
/// enabled protocol; a qualified token requires its protocol to be enabled.
///
/// Tokens are split on commas and ASCII whitespace, so order does not matter and
/// the result is a set. `top100`/`top-100` and `top1000`/`top-1000` are the only
/// keywords and are only recognised when they are the entire expression.
pub fn parse_port_plan(input: &str, tcp: bool, udp: bool) -> Result<PortPlan, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("port belirtilmedi".into());
    }
    if !tcp && !udp {
        return Err("en az bir protokol seçin (TCP veya UDP)".into());
    }
    let lower = input.to_ascii_lowercase();
    if lower == "top100" || lower == "top-100" {
        return Ok(PortPlan {
            tcp: if tcp { TOP_100.to_vec() } else { Vec::new() },
            udp: if udp { TOP_100.to_vec() } else { Vec::new() },
        });
    }
    if lower == "top1000" || lower == "top-1000" {
        let set = common_ports();
        return Ok(PortPlan {
            tcp: if tcp { set.clone() } else { Vec::new() },
            udp: if udp { set } else { Vec::new() },
        });
    }

    let mut tcp_ports = BTreeSet::new();
    let mut udp_ports = BTreeSet::new();
    for raw in input.split(|c: char| c == ',' || c.is_whitespace()) {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        let (protocol, body) = if let Some(rest) = token
            .strip_prefix("T:")
            .or_else(|| token.strip_prefix("t:"))
        {
            (Some(Protocol::Tcp), rest)
        } else if let Some(rest) = token
            .strip_prefix("U:")
            .or_else(|| token.strip_prefix("u:"))
        {
            (Some(Protocol::Udp), rest)
        } else {
            (None, token)
        };
        let mut expanded = Vec::new();
        expand_port_token(body, &mut expanded)?;
        match protocol {
            Some(Protocol::Tcp) => {
                if !tcp {
                    return Err(format!("{token}: TCP devre dışı bırakılmış"));
                }
                tcp_ports.extend(expanded);
            }
            Some(Protocol::Udp) => {
                if !udp {
                    return Err(format!("{token}: UDP devre dışı bırakılmış"));
                }
                udp_ports.extend(expanded);
            }
            None => {
                if tcp {
                    tcp_ports.extend(expanded.iter().copied());
                }
                if udp {
                    udp_ports.extend(expanded);
                }
            }
        }
        // Checked per token so an oversized expression fails before it expands
        // further. The factor of two accounts for unqualified tokens landing in
        // both sets, each of which may hold MAX_PORTS on its own.
        if tcp_ports.len() + udp_ports.len() > MAX_PORTS * 2 {
            return Err(format!("çok fazla port (sınır {MAX_PORTS})"));
        }
    }
    let plan = PortPlan {
        tcp: tcp_ports.into_iter().collect(),
        udp: udp_ports.into_iter().collect(),
    };
    if plan.is_empty() {
        return Err("port belirtilmedi".into());
    }
    Ok(plan)
}

/// Engine's "top1000": every port 1-1024 plus the usual high ports
/// (TOP_100 and every well-known port in the service table), sorted and unique.
pub fn common_ports() -> Vec<u16> {
    let mut set: BTreeSet<u16> = (1..=1024).collect();
    set.extend(TOP_100.iter().copied());
    set.extend(PORT_TABLE.iter().map(|(port, _)| *port));
    set.into_iter().collect()
}

/// Inclusive range expansion. Service names are matched before the token is
/// split on `-`, so hyphenated names like "ftp-data" never parse as a range.
fn expand_port_token(token: &str, out: &mut Vec<u16>) -> Result<(), String> {
    if token.is_empty() {
        return Err("boş port".into());
    }
    if let Some(port) = named_port(token) {
        out.push(port);
        return Ok(());
    }
    if let Some((left, right)) = token.split_once('-') {
        let start = parse_port_endpoint(left)?;
        let end = parse_port_endpoint(right)?;
        if start > end {
            return Err(format!("geçersiz port aralığı: {token}"));
        }
        out.extend(start..=end);
        return Ok(());
    }
    out.push(parse_port_endpoint(token)?);
    Ok(())
}

/// Union of the plan with both protocols enabled, sorted and deduplicated, and
/// re-checked against [`MAX_PORTS`] after the merge.
pub fn parse_ports(input: &str) -> Result<Vec<u16>, String> {
    let plan = parse_port_plan(input, true, true)?;
    let mut all: BTreeSet<u16> = plan.tcp.into_iter().collect();
    all.extend(plan.udp);
    if all.len() > MAX_PORTS {
        return Err(format!("çok fazla port (sınır {MAX_PORTS})"));
    }
    Ok(all.into_iter().collect())
}

/// One endpoint of an item, range or single port. Numeric is tried before the
/// service table; port 0 is rejected because it is not connectable.
fn parse_port_endpoint(token: &str) -> Result<u16, String> {
    let token = token.trim();
    if token.is_empty() {
        return Err("boş port".into());
    }
    if let Ok(port) = token.parse::<u16>() {
        if port == 0 {
            return Err("port 0 taranamaz".into());
        }
        return Ok(port);
    }
    if let Some(port) = named_port(token) {
        return Ok(port);
    }
    Err(format!("bilinmeyen port veya servis: {token}"))
}

// Case-insensitive lookup into PORT_TABLE; first match wins, which matters for
// names shared by several ports ("http" resolves to 80).
fn named_port(token: &str) -> Option<u16> {
    PORT_TABLE
        .iter()
        .find(|(_, service)| service.eq_ignore_ascii_case(token))
        .map(|(port, _)| *port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lists_ranges_and_names() {
        assert_eq!(parse_ports("22,80").unwrap(), vec![22, 80]);
        assert_eq!(parse_ports("1-3").unwrap(), vec![1, 2, 3]);
        assert_eq!(parse_ports("http,https").unwrap(), vec![80, 443]);
        assert_eq!(parse_ports("T:8080").unwrap(), vec![8080]);
    }

    #[test]
    fn parses_hyphenated_names() {
        assert_eq!(parse_ports("ftp-data,https-alt").unwrap(), vec![20, 8443]);
        assert_eq!(parse_ports("microsoft-ds").unwrap(), vec![445]);
    }

    #[test]
    fn rejects_bad_expressions() {
        assert!(parse_ports("").is_err());
        assert!(parse_ports("85-80").is_err());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("notaport").is_err());
    }

    #[test]
    fn protocol_prefixes_route_to_one_protocol() {
        let plan = parse_port_plan("T:80 T:443 U:53 U:161", true, true).unwrap();
        assert_eq!(plan.tcp, vec![80, 443]);
        assert_eq!(plan.udp, vec![53, 161]);
    }

    #[test]
    fn unqualified_ports_go_to_both_protocols() {
        let plan = parse_port_plan("22,443", true, true).unwrap();
        assert_eq!(plan.tcp, vec![22, 443]);
        assert_eq!(plan.udp, vec![22, 443]);
        let only_tcp = parse_port_plan("22,443", true, false).unwrap();
        assert_eq!(only_tcp.tcp, vec![22, 443]);
        assert!(only_tcp.udp.is_empty());
    }

    #[test]
    fn qualified_port_requires_its_protocol() {
        assert!(parse_port_plan("U:53", true, false).is_err());
        assert!(parse_port_plan("T:80", false, true).is_err());
        assert!(parse_port_plan("top100", false, false).is_err());
    }

    #[test]
    fn top100_respects_protocol_selection() {
        let plan = parse_port_plan("top100", false, true).unwrap();
        assert!(plan.tcp.is_empty());
        assert_eq!(plan.udp.len(), TOP_100.len());
    }

    #[test]
    fn top1000_covers_low_ports_and_well_known() {
        let ports = common_ports();
        assert!(ports.windows(2).all(|w| w[0] < w[1]));
        assert!(ports.contains(&1));
        assert!(ports.contains(&1024));
        assert!(ports.contains(&3389));
        assert!(ports.contains(&27017));
        assert!(ports.len() >= 1024 && ports.len() < 1200);
        let plan = parse_port_plan("top1000", true, false).unwrap();
        assert_eq!(plan.tcp.len(), ports.len());
    }

    #[test]
    fn top100_is_sorted_and_unique() {
        let ports = parse_ports("top100").unwrap();
        let mut sorted = ports.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(ports, sorted);
    }
}
