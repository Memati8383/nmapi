//! Report rendering: nmap-style text, JSON, CSV and nmaprun-compatible XML.
//! Deliberately dependency-free — the UTC date maths is done by hand so the
//! exporter pulls in no crates at scan time.

use std::net::IpAddr;

use crate::types::{PortResult, ScanReport};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Text,
    Json,
    Csv,
    Xml,
}

impl ExportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::Text => "txt",
            ExportFormat::Json => "json",
            ExportFormat::Csv => "csv",
            ExportFormat::Xml => "xml",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ExportFormat::Text => "Nmap-style text",
            ExportFormat::Json => "JSON",
            ExportFormat::Csv => "CSV",
            ExportFormat::Xml => "Nmap-style XML",
        }
    }

    pub fn file_filter(self) -> (&'static str, [&'static str; 1]) {
        match self {
            ExportFormat::Text => ("Text files", ["txt"]),
            ExportFormat::Json => ("JSON files", ["json"]),
            ExportFormat::Csv => ("CSV files", ["csv"]),
            ExportFormat::Xml => ("XML files", ["xml"]),
        }
    }

    pub fn render(self, report: &ScanReport) -> Result<String, String> {
        match self {
            ExportFormat::Text => Ok(to_text(report)),
            ExportFormat::Json => serde_json::to_string_pretty(report).map_err(|e| e.to_string()),
            ExportFormat::Csv => Ok(to_csv(report)),
            ExportFormat::Xml => Ok(to_xml(report)),
        }
    }
}

pub fn to_text(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Starting {} {} at {}\n",
        report.tool,
        report.version,
        crate::export::format_unix_utc(report.started_unix)
    ));
    out.push_str(&format!(
        "Scan targets: {}\nPorts: {}\n",
        report.targets, report.ports
    ));
    if report.cancelled {
        out.push_str("WARNING: the scan was cancelled; results are incomplete.\n");
    }

    let mut hosts: Vec<_> = report.hosts.clone();
    hosts.sort_by_key(|h| h.host);
    for host in hosts {
        if let Some(name) = &host.hostname {
            out.push_str(&format!("\nScan report for {name} ({})\n", host.host));
        } else {
            out.push_str(&format!("\nScan report for {}\n", host.host));
        }
        match host.status {
            crate::types::HostStatus::Up => out.push_str("Host is up.\n"),
            crate::types::HostStatus::Down => out.push_str("Host is down.\n"),
            crate::types::HostStatus::Unknown => {
                out.push_str("Host status: not determined (TCP connect probes only).\n")
            }
        }
        let mut rows: Vec<&PortResult> = report
            .results
            .iter()
            .filter(|r| r.host == host.host && r.state.is_open_like())
            .collect();
        rows.sort_by_key(|r| (r.port, r.protocol.as_str()));
        if rows.is_empty() {
            out.push_str("All probed ports were closed or filtered.\n");
            continue;
        }
        out.push_str(&format!(
            "{:<7} {:<12} {:<18} {}\n",
            "PORT", "STATE", "SERVICE", "VERSION"
        ));
        for r in rows {
            let service = r
                .service
                .as_ref()
                .and_then(|s| s.name.clone())
                .unwrap_or_else(|| "-".into());
            let version = r
                .service
                .as_ref()
                .and_then(|s| s.product_line())
                .unwrap_or_default();
            out.push_str(&format!(
                "{:<7} {:<12} {:<18} {}\n",
                format!("{}/{}", r.port, r.protocol),
                r.state.as_str(),
                service,
                version
            ));
            if let Some(banner) = &r.banner {
                out.push_str(&format!("    banner: {banner}\n"));
            }
            for f in &r.scripts {
                out.push_str(&format!("    script {}: {}\n", f.script, f.output));
            }
        }
    }

    for warning in &report.warnings {
        out.push_str(&format!("Warning: {warning}\n"));
    }
    out.push_str(&format!(
        "\n{} {} finished at {}; elapsed {:.2} s\n",
        report.tool,
        report.version,
        format_unix_utc(report.finished_unix),
        report.duration_ms as f64 / 1000.0
    ));
    out
}

fn csv_escape(value: &str) -> String {
    // CSV injection guard: Excel and LibreOffice evaluate a cell starting with
    // =, +, - or @ as a formula, so a hostile banner would execute in the reader's
    // spreadsheet. The leading apostrophe forces the cell to be read as text.
    let value = if value.starts_with(&['=', '+', '-', '@', '\t', '\r'][..]) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value
    }
}

pub fn to_csv(report: &ScanReport) -> String {
    let mut out = String::from(
        "host,hostname,port,protocol,state,service,product,version,extrainfo,tunnel,banner,latency_ms,reason\n",
    );
    for r in &report.results {
        let (service, product, version, extrainfo, tunnel) = match &r.service {
            Some(s) => (
                s.name.as_deref().unwrap_or(""),
                s.product.as_deref().unwrap_or(""),
                s.version.as_deref().unwrap_or(""),
                s.extrainfo.as_deref().unwrap_or(""),
                s.tunnel.as_deref().unwrap_or(""),
            ),
            None => ("", "", "", "", ""),
        };
        out.push_str(
            &[
                csv_escape(&r.host.to_string()),
                csv_escape(r.hostname.as_deref().unwrap_or("")),
                r.port.to_string(),
                r.protocol.as_str().to_string(),
                r.state.as_str().to_string(),
                csv_escape(service),
                csv_escape(product),
                csv_escape(version),
                csv_escape(extrainfo),
                csv_escape(tunnel),
                csv_escape(r.banner.as_deref().unwrap_or("")),
                csv_escape(
                    &r.scripts
                        .iter()
                        .map(|f| format!("{}: {}", f.script, f.output))
                        .collect::<Vec<_>>()
                        .join(" | "),
                ),
                r.latency_ms.map(|v| v.to_string()).unwrap_or_default(),
                csv_escape(&r.reason),
            ]
            .join(","),
        );
        out.push('\n');
    }
    out
}

// XML 1.0 forbids control characters other than tab, LF and CR. A raw banner byte
// in that range makes the parser reject the whole document, so it becomes a space.
fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && !matches!(c, '\n' | '\r' | '\t') => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

// Emitted in nmap's `nmaprun` shape so existing consumers (zenmap, nmap-xml
// readers, XSL stylesheets) can open it without a translation layer.
pub fn to_xml(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(&format!(
        "<nmaprun scanner=\"{}\" version=\"{}\" xmloutputversion=\"1.05\" start=\"{}\" args=\"{}\">\n",
        xml_escape(&report.tool),
        xml_escape(&report.version),
        report.started_unix,
        xml_escape(&format!("-p {} {}", report.ports, report.targets))
    ));
    let tcp_count = report
        .results
        .iter()
        .filter(|r| r.protocol.as_str() == "tcp")
        .count();
    let udp_count = report.results.len() - tcp_count;
    if tcp_count > 0 {
        out.push_str(&format!(
            "  <scaninfo type=\"connect\" protocol=\"tcp\" numservices=\"{tcp_count}\"/>\n"
        ));
    }
    if udp_count > 0 {
        out.push_str(&format!(
            "  <scaninfo type=\"udp\" protocol=\"udp\" numservices=\"{udp_count}\"/>\n"
        ));
    }
    for host in &report.hosts {
        out.push_str("  <host>\n");
        // "user-set" is nmap's marker for a host status that came from the target
        // list rather than from a probe.
        out.push_str(&format!(
            "    <status state=\"{}\" reason=\"user-set\"/>\n",
            host.status.as_str()
        ));
        let addrtype = if matches!(host.host, IpAddr::V4(_)) {
            "ipv4"
        } else {
            "ipv6"
        };
        out.push_str(&format!(
            "    <address addr=\"{}\" addrtype=\"{}\"/>\n",
            host.host, addrtype
        ));
        out.push_str("    <hostnames>\n");
        if let Some(name) = &host.hostname {
            out.push_str(&format!(
                "      <hostname name=\"{}\" type=\"PTR\"/>\n",
                xml_escape(name)
            ));
        }
        out.push_str("    </hostnames>\n");
        out.push_str("    <ports>\n");
        for r in report.results.iter().filter(|r| r.host == host.host) {
            out.push_str(&format!(
                "      <port protocol=\"{}\" portid=\"{}\">\n",
                r.protocol.as_str(),
                r.port
            ));
            out.push_str(&format!(
                "        <state state=\"{}\" reason=\"{}\"/>\n",
                r.state.as_str(),
                xml_escape(&r.reason)
            ));
            if let Some(service) = &r.service {
                out.push_str("        <service");
                if let Some(name) = &service.name {
                    out.push_str(&format!(" name=\"{}\"", xml_escape(name)));
                }
                if let Some(product) = &service.product {
                    out.push_str(&format!(" product=\"{}\"", xml_escape(product)));
                }
                if let Some(version) = &service.version {
                    out.push_str(&format!(" version=\"{}\"", xml_escape(version)));
                }
                if let Some(extra) = &service.extrainfo {
                    out.push_str(&format!(" extrainfo=\"{}\"", xml_escape(extra)));
                }
                if let Some(tunnel) = &service.tunnel {
                    out.push_str(&format!(" tunnel=\"{}\"", xml_escape(tunnel)));
                }
                out.push_str(" method=\"probed\"/>\n");
            }
            if let Some(banner) = &r.banner {
                out.push_str(&format!(
                    "        <servicefp>{}</servicefp>\n",
                    xml_escape(banner)
                ));
            }
            out.push_str("      </port>\n");
        }
        out.push_str("    </ports>\n");
        out.push_str("  </host>\n");
    }
    out.push_str(&format!(
        "  <runstats><finished time=\"{}\"/><hosts up=\"{}\" down=\"0\" total=\"{}\"/></runstats>\n",
        report.finished_unix,
        report.hosts.iter().filter(|h| h.status == crate::types::HostStatus::Up).count(),
        report.hosts.len()
    ));
    out.push_str("</nmaprun>\n");
    out
}

/// Always UTC, never the machine's local zone — reports are compared across hosts.
pub fn format_unix_utc(unix: u64) -> String {
    // Split off whole days first, then let the civil-date conversion handle the
    // calendar. No leap seconds — same convention as Unix time itself.
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        year,
        month,
        day,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Howard Hinnant's days-from-civil inverse: days since 1970-01-01 to
/// (year, month, day).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // 719_468 rebases the epoch to 0000-03-01 so the leap day lands last in the
    // shifted year; 146_097 is the exact day count of one 400-year Gregorian era.
    let z = z + 719_468;
    // The subtraction for negative z emulates floor division; truncating division
    // would round toward zero and land one era off for pre-1970 dates.
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    // `mp` counts months from March (0..=11); the trailing correction restores the
    // calendar month and rolls the year forward for January and February.
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_epoch() {
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_unix_utc(1_700_000_000), "2023-11-14 22:13:20 UTC");
    }

    #[test]
    fn csv_quotes_commas() {
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
    }
}
