//! Shared data model: port results, host summaries, the finished report and the
//! event stream between scanner and UI. Field names and enum spellings are the
//! on-disk JSON format, so renaming any of them breaks saved history and exports.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

pub const TOOL_NAME: &str = "nmapi";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// `as_str()` and the serde kebab-case form must stay identical: both end up in
/// reports, and history diffs compare the string form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PortState {
    Open,
    Closed,
    Filtered,
    /// UDP result: no answer and no ICMP error was observed.
    OpenFiltered,
    Unknown,
}

impl PortState {
    pub fn as_str(self) -> &'static str {
        match self {
            PortState::Open => "open",
            PortState::Closed => "closed",
            PortState::Filtered => "filtered",
            PortState::OpenFiltered => "open|filtered",
            PortState::Unknown => "unknown",
        }
    }

    pub fn is_open_like(self) -> bool {
        matches!(self, PortState::Open | PortState::OpenFiltered)
    }
}

impl fmt::Display for PortState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceSource {
    /// Only the well-known port number was used; no traffic was parsed.
    PortTable,
    /// A service banner or probe response was parsed.
    Banner,
    Tls,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub extrainfo: Option<String>,
    pub tunnel: Option<String>,
    #[serde(default)]
    pub cpe: Vec<String>,
    pub source: ServiceSource,
}

impl ServiceInfo {
    pub fn from_port(name: Option<String>) -> Option<Self> {
        name.map(|name| ServiceInfo {
            name: Some(name),
            product: None,
            version: None,
            extrainfo: None,
            tunnel: None,
            cpe: Vec::new(),
            source: ServiceSource::PortTable,
        })
    }

    /// Joined "product version (extrainfo)" line; `None` when all three are empty.
    pub fn product_line(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(p) = &self.product {
            parts.push(p.clone());
        }
        if let Some(v) = &self.version {
            parts.push(v.clone());
        }
        let mut s = parts.join(" ");
        if let Some(extra) = &self.extrainfo {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push('(');
            s.push_str(extra);
            s.push(')');
        }
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

/// One NSE-style script result attached to an open port.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScriptFinding {
    pub script: String,
    pub output: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PortResult {
    pub host: IpAddr,
    pub hostname: Option<String>,
    pub port: u16,
    pub protocol: Protocol,
    pub state: PortState,
    pub reason: String,
    pub service: Option<ServiceInfo>,
    pub banner: Option<String>,
    #[serde(default)]
    pub scripts: Vec<ScriptFinding>,
    /// Round-trip time in milliseconds; `None` when the probe path never timed the
    /// exchange, e.g. SYN-scan results that service detection did not enrich.
    pub latency_ms: Option<u64>,
}

impl PortResult {
    pub fn service_label(&self) -> String {
        let mut label = String::new();
        if let Some(tunnel) = self.service.as_ref().and_then(|s| s.tunnel.as_ref()) {
            label.push_str(tunnel);
            label.push('/');
        }
        if let Some(name) = self.service.as_ref().and_then(|s| s.name.as_ref()) {
            label.push_str(name);
        }
        if let Some(product) = self.service.as_ref().and_then(|s| s.product_line()) {
            if !label.is_empty() {
                label.push(' ');
            }
            label.push_str(&product);
        }
        if label.is_empty() {
            "-".to_string()
        } else {
            label
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostStatus {
    Up,
    Down,
    Unknown,
}

impl HostStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            HostStatus::Up => "up",
            HostStatus::Down => "down",
            HostStatus::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostSummary {
    pub host: IpAddr,
    pub hostname: Option<String>,
    pub status: HostStatus,
    /// Best-effort OS guess from TTL (e.g. "Windows (TTL 128)").
    #[serde(default)]
    pub os_guess: Option<String>,
    pub open_ports: usize,
    pub probed_ports: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub started_unix: u64,
    pub finished_unix: u64,
    pub duration_ms: u64,
    pub targets: String,
    pub ports: String,
    pub results: Vec<PortResult>,
    pub hosts: Vec<HostSummary>,
    pub warnings: Vec<String>,
    pub cancelled: bool,
}

/// Snapshot of the scan parameters, built from `Settings` when a scan starts so
/// edits made while it runs cannot reach the worker.
#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub targets: String,
    pub ports: String,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub tcp: bool,
    pub udp: bool,
    pub service_detection: bool,
    pub dns_lookup: bool,
    pub host_discovery: bool,
    /// NSE-style script ids; only ever run against open TCP ports.
    pub scripts: Vec<String>,
    /// Best-effort TTL-based OS guess per host, one ICMP echo each.
    pub os_detection: bool,
    /// Use SYN (half-open) scanning when Npcap is available, otherwise fall back
    /// to a full connect scan.
    pub syn_scan: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            targets: "127.0.0.1".into(),
            ports: "1-1024".into(),
            timeout_ms: 800,
            concurrency: 200,
            tcp: true,
            udp: false,
            service_detection: true,
            dns_lookup: true,
            host_discovery: false,
            scripts: Vec::new(),
            os_detection: false,
            syn_scan: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanPhase {
    Resolving,
    Discovery,
    Scanning,
    Finishing,
}

#[derive(Clone, Debug)]
pub enum ScanEvent {
    Phase {
        phase: ScanPhase,
        message: String,
    },
    Host {
        host: IpAddr,
        hostname: Option<String>,
        status: HostStatus,
    },
    /// Live result for an open/open|filtered port. Closed results are never sent
    /// here; they only exist in the final report.
    Open {
        result: PortResult,
    },
    Progress {
        done: u64,
        total: u64,
    },
    Warning(String),
    Finished {
        report: ScanReport,
    },
    Failed {
        message: String,
    },
}
