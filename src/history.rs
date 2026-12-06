//! On-disk scan history: every finished scan is kept as a JSON report under the
//! same config directory as the settings file. A broken or half-written report is
//! skipped when listing, never surfaced as an error to the caller.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::types::{HostStatus, PortResult, Protocol, ScanReport};

/// Row of the history list. Everything except `path` is read out of the report
/// file once, at listing time.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HistoryEntry {
    /// Absolute path to the report JSON, later passed to `load_report`.
    pub path: PathBuf,
    pub started_unix: u64,
    pub duration_ms: u64,
    pub targets: String,
    pub ports: String,
    /// Counts open-like results only, so it matches what the diff calls present.
    pub open_ports: usize,
    pub host_count: usize,
    pub cancelled: bool,
}

fn scans_dir() -> Option<PathBuf> {
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.is_empty() {
            return Some(PathBuf::from(appdata).join("nmapi").join("scans"));
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("nmapi")
            .join("scans"),
    )
}

/// Persist a report, named by start time. Keeps at most `MAX_REPORTS` files.
pub fn save_report(report: &ScanReport) -> Result<PathBuf, String> {
    let dir = scans_dir().ok_or_else(|| "could not locate a history directory".to_string())?;
    save_report_in(&dir, report)
}

/// Cap on retained reports; a scan every minute would otherwise fill the disk.
/// Pruning runs after each save, so the directory never sits above this count.
pub const MAX_REPORTS: usize = 30;

pub fn save_report_in(dir: &Path, report: &ScanReport) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    // Start time plus duration: unique per scan without needing a clock read, and
    // still readable when someone opens the directory by hand.
    let name = format!("scan-{}-{}.json", report.started_unix, report.duration_ms);
    let path = dir.join(name);
    let json = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| format!("write {}: {e}", path.display()))?;
    prune(dir, MAX_REPORTS);
    Ok(path)
}

/// Delete the oldest reports beyond `keep`, oldest read from file mtime rather
/// than the name: a copied or restored file still ages correctly. Best effort, a
/// failed delete is left for the next save.
fn prune(dir: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "json"))
        .filter_map(|e| {
            let meta = e.metadata().ok()?;
            Some((meta.modified().ok()?, e.path()))
        })
        .collect();
    if files.len() <= keep {
        return;
    }
    files.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, path) in files.into_iter().skip(keep) {
        let _ = fs::remove_file(path);
    }
}

/// Newest first, sorted on the report's own `started_unix`, not on mtime.
pub fn list_reports() -> Vec<HistoryEntry> {
    match scans_dir() {
        Some(dir) => list_reports_in(&dir),
        None => Vec::new(),
    }
}

pub fn list_reports_in(dir: &Path) -> Vec<HistoryEntry> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<HistoryEntry> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .filter_map(|path| summarize(&path))
        .collect();
    out.sort_by_key(|e| std::cmp::Reverse(e.started_unix));
    out
}

/// The whole report has to be parsed to count open ports and hosts, so a corrupt
/// file is the expensive case; `None` lets the caller skip it.
fn summarize(path: &Path) -> Option<HistoryEntry> {
    let raw = fs::read_to_string(path).ok()?;
    let report: ScanReport = serde_json::from_str(&raw).ok()?;
    Some(HistoryEntry {
        path: path.to_path_buf(),
        started_unix: report.started_unix,
        duration_ms: report.duration_ms,
        targets: report.targets,
        ports: report.ports,
        open_ports: report
            .results
            .iter()
            .filter(|r| r.state.is_open_like())
            .count(),
        host_count: report.hosts.len(),
        cancelled: report.cancelled,
    })
}

pub fn load_report(path: &Path) -> Result<ScanReport, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_str::<ScanReport>(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
}

/// Result of comparing two reports. `changed` holds (old, new) pairs.
#[derive(Clone, Debug, Default)]
pub struct Diff {
    pub added: Vec<PortResult>,
    pub removed: Vec<PortResult>,
    pub changed: Vec<(PortResult, PortResult)>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// Identity of a port across reports. Hostname and banner are deliberately out:
/// they change without the finding changing.
fn key(r: &PortResult) -> (std::net::IpAddr, u16, Protocol) {
    (r.host, r.port, r.protocol)
}

/// What counts as "changed": state plus the rendered service label, so a new
/// banner that moves the product version shows up.
fn describe(r: &PortResult) -> (String, String) {
    (r.state.as_str().to_string(), r.service_label())
}

/// Compare an older report (`base`) with a newer one (`next`).
/// Added = open-like in `next` only. Removed = open-like in `base` only, so a port
/// that went closed counts as removed. Changed = open-like in both with a different
/// state or service label. Closed and filtered rows in `next` are invisible here.
pub fn diff_reports(base: &ScanReport, next: &ScanReport) -> Diff {
    let mut diff = Diff::default();
    for r in &next.results {
        if !r.state.is_open_like() {
            continue;
        }
        match base.results.iter().find(|b| key(b) == key(r)) {
            Some(b) if b.state.is_open_like() => {
                if describe(b) != describe(r) {
                    diff.changed.push((b.clone(), r.clone()));
                }
            }
            _ => diff.added.push(r.clone()),
        }
    }
    for b in &base.results {
        if !b.state.is_open_like() {
            continue;
        }
        let seen = next.results.iter().find(|r| key(r) == key(b));
        let still_open = seen.is_some_and(|r| r.state.is_open_like());
        if !still_open {
            diff.removed.push(b.clone());
        }
    }
    // Stable output: sort by host, port, protocol.
    let order = |a: &PortResult, b: &PortResult| {
        (a.host, a.port, a.protocol.as_str()).cmp(&(b.host, b.port, b.protocol.as_str()))
    };
    diff.added.sort_by(order);
    diff.removed.sort_by(order);
    diff.changed.sort_by(|a, b| order(&a.0, &b.0));
    diff
}

/// Hosts whose discovery probe answered, as shown on the KPI cards. `Unknown`
/// never counts, even though the host was probed.
pub fn up_hosts(report: &ScanReport) -> usize {
    report
        .hosts
        .iter()
        .filter(|h| h.status == HostStatus::Up)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{PortState, ServiceInfo, ServiceSource};

    fn result(port: u16, state: PortState, name: &str) -> PortResult {
        PortResult {
            host: "127.0.0.1".parse().unwrap(),
            hostname: None,
            port,
            protocol: Protocol::Tcp,
            state,
            reason: "test".into(),
            service: Some(ServiceInfo {
                name: Some(name.into()),
                product: None,
                version: None,
                extrainfo: None,
                tunnel: None,
                cpe: Vec::new(),
                source: ServiceSource::Banner,
            }),
            banner: None,
            scripts: Vec::new(),
            latency_ms: None,
        }
    }

    fn report(results: Vec<PortResult>) -> ScanReport {
        ScanReport {
            tool: "nmapi".into(),
            version: "0".into(),
            started_unix: 1,
            finished_unix: 2,
            duration_ms: 1,
            targets: "127.0.0.1".into(),
            ports: "1".into(),
            results,
            hosts: Vec::new(),
            warnings: Vec::new(),
            cancelled: false,
        }
    }

    #[test]
    fn diff_reports_flags_added_removed_changed() {
        let base = report(vec![
            result(22, PortState::Open, "ssh"),
            result(80, PortState::Open, "http"),
            result(443, PortState::Open, "https"),
        ]);
        let next = report(vec![
            result(22, PortState::Open, "ssh"),
            result(80, PortState::Open, "nginx"),
            result(8080, PortState::Open, "http"),
        ]);
        let d = diff_reports(&base, &next);
        assert_eq!(d.added.len(), 1);
        assert_eq!(d.added[0].port, 8080);
        assert_eq!(d.removed.len(), 1);
        assert_eq!(d.removed[0].port, 443);
        assert_eq!(d.changed.len(), 1);
        assert_eq!(d.changed[0].0.port, 80);
    }

    #[test]
    fn history_roundtrip_and_prune() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("nmapi-history-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for i in 0..3 {
            let mut r = report(vec![result(80, PortState::Open, "http")]);
            r.started_unix = 1_700_000_000 + i;
            save_report_in(&dir, &r).unwrap();
        }
        let entries = list_reports_in(&dir);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].started_unix, 1_700_000_002);
        let loaded = load_report(&entries[0].path).unwrap();
        assert_eq!(loaded.results.len(), 1);
        prune(&dir, 2);
        assert_eq!(list_reports_in(&dir).len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
