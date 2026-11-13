//! Parses and expands scan targets: literal IPs, ranges, CIDR blocks and
//! hostnames. Every expansion is capped at `MAX_TARGETS`, and literals get first
//! claim on that budget, so DNS results are the ones dropped.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use ipnet::IpNet;

/// Ceiling on the total number of addresses one scan resolves to; CIDR blocks
/// and ranges that would exceed it are rejected at parse time.
pub const MAX_TARGETS: usize = 65_536;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetSpec {
    Ip(IpAddr),
    Range(IpAddr, IpAddr),
    Cidr(IpNet),
    Hostname(String),
}

pub struct ResolvedTargets {
    pub ips: Vec<IpAddr>,
    pub names: HashMap<IpAddr, String>,
    pub errors: Vec<String>,
}

impl ResolvedTargets {
    pub fn is_empty(&self) -> bool {
        self.ips.is_empty()
    }
}

/// Parse a whitespace/comma/semicolon separated list of IPs, CIDR blocks, IPv4
/// ranges and hostnames.
///
/// The check order is the contract: CIDR, then a literal IP, then `a.b.c.d-e.f.g.h`
/// or the shorthand `a.b.c.d-N` range, and only then a hostname. Tokens that look
/// like a range or that contain `:` are rejected here rather than being handed
/// to DNS, so a typo fails at validation instead of during resolution.
pub fn parse_targets(input: &str) -> Result<Vec<TargetSpec>, String> {
    let mut specs = Vec::new();
    for raw in input.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        if token.contains('/') {
            let net: IpNet = token
                .parse()
                .map_err(|_| format!("geçersiz CIDR hedefi: {token}"))?;
            ensure_expandable(&net)?;
            specs.push(TargetSpec::Cidr(net));
            continue;
        }
        if let Ok(ip) = token.parse::<IpAddr>() {
            specs.push(TargetSpec::Ip(ip));
            continue;
        }
        if let Some((start, end)) = parse_ipv4_range(token) {
            if u32::from(end) - u32::from(start) >= MAX_TARGETS as u32 {
                return Err(format!("aralık çok büyük: {token} (sınır {MAX_TARGETS})"));
            }
            specs.push(TargetSpec::Range(IpAddr::V4(start), IpAddr::V4(end)));
            continue;
        }
        // A token shaped like an IPv4 range whose end is before its start is a
        // mistake, not a hostname. Say so instead of letting DNS fail later.
        if looks_like_ipv4_range(token) {
            return Err(format!(
                "geçersiz aralık: {token} (başlangıç bitişten küçük olmalı)"
            ));
        }
        if token.contains(':') {
            // A bare IPv6 address would already have parsed above; reject host:port and malformed IPv6.
            return Err(format!("geçersiz hedef: {token}"));
        }
        if token.starts_with('-') {
            return Err(format!("geçersiz hedef: {token}"));
        }
        specs.push(TargetSpec::Hostname(token.to_string()));
    }
    if specs.is_empty() {
        return Err("hedef belirtilmedi".into());
    }
    Ok(specs)
}

fn parse_ipv4_range(token: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (left, right) = token.split_once('-')?;
    let start: Ipv4Addr = left.trim().parse().ok()?;
    let end: Ipv4Addr = match right.trim().parse() {
        Ok(ip) => ip,
        Err(_) => {
            let last: u8 = right.trim().parse().ok()?;
            let mut octets = start.octets();
            octets[3] = last;
            Ipv4Addr::from(octets)
        }
    };
    (start <= end).then_some((start, end))
}

/// True for tokens that are an IPv4 range with a malformed or reversed end.
fn looks_like_ipv4_range(token: &str) -> bool {
    let Some((left, right)) = token.split_once('-') else {
        return false;
    };
    let Ok(start) = left.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    match right.trim().parse::<Ipv4Addr>() {
        Ok(end) => start > end,
        Err(_) => right.trim().parse::<u8>().is_ok(),
    }
}

fn ensure_expandable(net: &IpNet) -> Result<(), String> {
    match net {
        IpNet::V4(v4) => {
            let count = 1u64 << (32 - v4.prefix_len());
            if count > MAX_TARGETS as u64 {
                Err(format!(
                    "hedef bloğu {net} {count} adrese genişliyor (sınır {MAX_TARGETS}); elle bölün"
                ))
            } else {
                Ok(())
            }
        }
        IpNet::V6(v6) => {
            // /112 is the widest IPv6 prefix that still fits in MAX_TARGETS.
            if v6.prefix_len() < 112 {
                Err(format!(
                    "IPv6 bloğu {net} çok büyük (en fazla {} adres); /112 veya daha dar kullanın",
                    MAX_TARGETS
                ))
            } else {
                Ok(())
            }
        }
    }
}

fn expand_spec(spec: &TargetSpec, out: &mut Vec<IpAddr>) {
    match spec {
        TargetSpec::Ip(ip) => out.push(*ip),
        TargetSpec::Range(start, end) => {
            if let (IpAddr::V4(a), IpAddr::V4(b)) = (start, end) {
                for value in u32::from(*a)..=u32::from(*b) {
                    out.push(IpAddr::V4(Ipv4Addr::from(value)));
                }
            }
        }
        TargetSpec::Cidr(net) => match net {
            IpNet::V4(v4) => {
                // hosts() drops the network and broadcast address; /31 and /32 keep theirs.
                for ip in v4.hosts() {
                    out.push(IpAddr::V4(ip));
                }
            }
            IpNet::V6(v6) => {
                for ip in v6.hosts().take(MAX_TARGETS) {
                    out.push(IpAddr::V6(ip));
                }
            }
        },
        TargetSpec::Hostname(_) => {}
    }
}

/// Expand literal targets and resolve hostnames.
///
/// Resolution is concurrent but folding is deterministic: literal targets are
/// collected first, hostname answers after. Once the `MAX_TARGETS` budget is
/// spent, further addresses are dropped with an entry in `errors` instead of
/// failing the whole scan. `names` keeps the first name seen for each address.
pub async fn resolve_targets(specs: &[TargetSpec]) -> ResolvedTargets {
    let mut ips = Vec::new();
    let mut names = HashMap::new();
    let mut errors = Vec::new();
    let mut hosts: Vec<(String, IpAddr)> = Vec::new();

    let mut seen: HashSet<IpAddr> = HashSet::new();

    // All hostname lookups are spawned up front so they overlap. Their results are
    // folded in only after the literal targets, which is what keeps literals at
    // the front of the MAX_TARGETS budget. Each lookup gets its own 5s timeout.
    let lookups: Vec<_> = specs
        .iter()
        .filter_map(|s| match s {
            TargetSpec::Hostname(name) => Some(name.clone()),
            _ => None,
        })
        .map(|name| {
            tokio::spawn(async move {
                let found = tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::net::lookup_host((name.as_str(), 0)),
                )
                .await
                .map(|r| r.map(|a| a.map(|a| a.ip()).collect::<Vec<_>>()));
                (name, found)
            })
        })
        .collect();

    for spec in specs {
        match spec {
            TargetSpec::Hostname(_) => {}
            other => {
                let mut expanded = Vec::new();
                expand_spec(other, &mut expanded);
                // Literals are expanded before any DNS result is considered, so the
                // overflow here trims this expansion, never an earlier target.
                if ips.len() + expanded.len() > MAX_TARGETS {
                    errors.push(format!(
                        "hedef sınırı aşıldı ({}); bazı hedefler yok sayıldı",
                        MAX_TARGETS
                    ));
                    expanded.truncate(MAX_TARGETS.saturating_sub(ips.len()));
                }
                for ip in expanded {
                    if seen.insert(ip) {
                        ips.push(ip);
                    }
                }
            }
        }
    }

    for lookup in lookups {
        let Ok((name, found)) = lookup.await else {
            continue;
        };
        match found {
            Ok(Ok(addrs)) if addrs.is_empty() => errors.push(format!("{name}: adres bulunamadı")),
            Ok(Ok(addrs)) => hosts.extend(addrs.into_iter().map(|ip| (name.clone(), ip))),
            Ok(Err(e)) => errors.push(format!("{name}: {e}")),
            Err(_) => errors.push(format!("{name}: DNS zaman aşımı")),
        }
    }

    for (name, ip) in hosts {
        if !seen.contains(&ip) && ips.len() >= MAX_TARGETS {
            errors.push(format!("hedef sınırı aşıldı; {name} ({ip}) yok sayıldı"));
            continue;
        }
        // First name that resolves to an address wins; later aliases are ignored.
        names.entry(ip).or_insert(name);
        if seen.insert(ip) {
            ips.push(ip);
        }
    }

    ResolvedTargets { ips, names, errors }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_reversed_and_oversized_ranges() {
        assert!(parse_targets("10.0.0.5-10.0.0.1").is_err());
        assert!(parse_targets("10.0.0.30-10").is_err());
        assert!(parse_targets("10.0.0.1-3").is_ok());
    }

    #[test]
    fn rejects_cidr_larger_than_limit() {
        assert!(parse_targets("10.0.0.0/0").is_err());
        assert!(parse_targets("10.0.0.0/16").is_ok());
        assert!(parse_targets("fd00::/64").is_err());
    }

    #[test]
    fn rejects_host_port_and_bad_tokens() {
        assert!(parse_targets("example.com:80").is_err());
        assert!(parse_targets("-bad.example").is_err());
        assert!(parse_targets("   ").is_err());
    }

    #[test]
    fn range_is_limited() {
        assert!(parse_targets("0.0.0.0-255.255.255.255").is_err());
        assert!(parse_targets("10.0.0.0-10.0.255.255").is_ok());
        assert!(parse_targets("10.0.0.0-10.1.0.0").is_err());
    }
}
