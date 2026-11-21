//! Orchestrates one scan: validation, target resolution, host discovery, raw SYN
//! and probe phases, then the report. Progress goes out on an mpsc channel and the
//! cancel flag is polled at every spawn gate, never inside a running probe.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::task::JoinSet;

use crate::input::{parse_targets, resolve_targets};
use crate::ports::{parse_port_plan, PortPlan};
use crate::probe::{host_discovery, probe, ProbeJob};
use crate::types::{
    HostStatus, HostSummary, PortResult, PortState, Protocol, ScanConfig, ScanEvent, ScanPhase,
    ScanReport, TOOL_NAME, TOOL_VERSION,
};

/// Hard ceiling on probes per scan (targets × ports, and the port count alone at
/// validation time). Exceeding it is a refusal, never a silent truncation.
pub const MAX_JOBS: u64 = 500_000;

pub type Notifier = Arc<dyn Fn() + Send + Sync>;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn emit(tx: &std::sync::mpsc::Sender<ScanEvent>, notify: &Notifier, event: ScanEvent) {
    let _ = tx.send(event);
    notify();
}

fn failure(tx: &std::sync::mpsc::Sender<ScanEvent>, notify: &Notifier, message: String) {
    emit(tx, notify, ScanEvent::Failed { message });
}

fn event(phase: ScanPhase, message: impl Into<String>) -> ScanEvent {
    ScanEvent::Phase {
        phase,
        message: message.into(),
    }
}

/// Validate and expand a configuration before any packet is sent: target list,
/// protocol selection, port plan, the `MAX_JOBS` budget, concurrency (1..=4096)
/// and timeout (50..=60000 ms). The error strings are shown to the user verbatim.
pub fn validate(config: &ScanConfig) -> Result<(Vec<crate::input::TargetSpec>, PortPlan), String> {
    let specs = parse_targets(&config.targets)?;
    if !config.tcp && !config.udp {
        return Err("en az bir protokol seçin (TCP veya UDP)".into());
    }
    let ports = parse_port_plan(&config.ports, config.tcp, config.udp)?;
    if ports.total() as u64 > MAX_JOBS {
        return Err(format!(
            "port listesi çok büyük: {} port, {MAX_JOBS} prob sınırını aşıyor",
            ports.total()
        ));
    }
    if config.concurrency == 0 || config.concurrency > 4096 {
        return Err("eşzamanlılık 1 ile 4096 arasında olmalı".into());
    }
    if config.timeout_ms < 50 || config.timeout_ms > 60_000 {
        return Err("zaman aşımı 50 ile 60000 ms arasında olmalı".into());
    }
    Ok((specs, ports))
}

/// Run one scan to completion. Progress events go to `tx` and each one calls
/// `notify()` so the UI can repaint; the final report is returned and also sent
/// as `Finished`.
///
/// `cancel` is polled at every spawn gate, so cancelling stops new work instead of
/// killing in-flight probes, and the returned report is marked `cancelled`. Work
/// skipped for any reason (IPv6 SYN, truncation) is reported in `warnings` rather
/// than dropped silently.
pub async fn run_scan(
    config: ScanConfig,
    tx: std::sync::mpsc::Sender<ScanEvent>,
    notify: Notifier,
    cancel: Arc<AtomicBool>,
) -> Result<ScanReport, String> {
    let started_instant = Instant::now();
    let started_unix = now_unix();

    let (specs, ports) = validate(&config)?;
    let scripts = crate::scripts::resolve_scripts(&config.scripts)?;

    emit(
        &tx,
        &notify,
        event(ScanPhase::Resolving, "Hedefler çözümleniyor…"),
    );

    let mut resolved = resolve_targets(&specs).await;
    let mut warnings = resolved.errors.clone();
    for w in &warnings {
        emit(&tx, &notify, ScanEvent::Warning(w.clone()));
    }
    if resolved.is_empty() {
        let message = "hiçbir hedef çözümlenemedi".to_string();
        failure(&tx, &notify, message.clone());
        return Err(message);
    }

    // Reverse DNS for literal targets. Forward-resolved names are already known.
    if config.dns_lookup {
        // Reverse lookups are for literal targets only; forward-resolved names are
        // already known. The 1024 cap keeps a large scan from spending minutes on
        // PTR queries, and the 64-wide window below keeps the resolver unbounded
        // in neither concurrency nor total time.
        const MAX_REVERSE: usize = 1024;
        let pending: Vec<std::net::IpAddr> = resolved
            .ips
            .iter()
            .filter(|ip| !resolved.names.contains_key(ip))
            .take(MAX_REVERSE)
            .copied()
            .collect();
        if resolved
            .ips
            .iter()
            .filter(|ip| !resolved.names.contains_key(ip))
            .count()
            > MAX_REVERSE
        {
            let warning =
                format!("ters DNS ilk {MAX_REVERSE} hedefle sınırlandı ({MAX_REVERSE} sorgu)");
            warnings.push(warning.clone());
            emit(&tx, &notify, ScanEvent::Warning(warning));
        }
        if !pending.is_empty() {
            let mut lookups = JoinSet::new();
            let mut iter = pending.into_iter();
            loop {
                while lookups.len() < 64 && !cancel.load(Ordering::Relaxed) {
                    match iter.next() {
                        Some(ip) => {
                            let timeout = config.timeout_ms.min(2000);
                            lookups.spawn(async move {
                                (ip, crate::reverse::reverse_lookup(ip, timeout).await)
                            });
                        }
                        None => break,
                    }
                }
                match lookups.join_next().await {
                    Some(Ok((ip, Some(name)))) => {
                        resolved.names.insert(ip, name);
                    }
                    Some(_) => {}
                    None => break,
                }
            }
        }
    }

    let mut results: Vec<PortResult> = Vec::new();
    let mut hosts_by_ip: BTreeMap<std::net::IpAddr, (Option<String>, HostStatus)> = BTreeMap::new();
    for ip in &resolved.ips {
        hosts_by_ip.insert(*ip, (resolved.names.get(ip).cloned(), HostStatus::Unknown));
    }

    // Optional host discovery (extra TCP probes). Failure here is not proof the host is down.
    if config.host_discovery && !cancel.load(Ordering::Relaxed) {
        emit(
            &tx,
            &notify,
            event(ScanPhase::Discovery, "Canlı hostlar keşfediliyor…"),
        );
        let mut discovery = JoinSet::new();
        // Discovery costs a full timeout per host, so it is capped at 64 in flight
        // even when the port scan concurrency is higher.
        let limit = config
            .concurrency
            .clamp(1, 64)
            .min(resolved.ips.len().max(1));
        let mut iter = resolved.ips.iter().copied();
        loop {
            while discovery.len() < limit && !cancel.load(Ordering::Relaxed) {
                match iter.next() {
                    Some(ip) => {
                        let timeout = config.timeout_ms;
                        discovery.spawn(async move { (ip, host_discovery(ip, timeout).await) });
                    }
                    None => break,
                }
            }
            match discovery.join_next().await {
                Some(Ok((ip, status))) => {
                    if let Some(entry) = hosts_by_ip.get_mut(&ip) {
                        entry.1 = status;
                    }
                    emit(
                        &tx,
                        &notify,
                        ScanEvent::Host {
                            host: ip,
                            hostname: resolved.names.get(&ip).cloned(),
                            status,
                        },
                    );
                }
                Some(Err(_)) => {}
                None => break,
            }
        }
    }

    // Cancelled before the probe phase started: still emit a well-formed report so
    // the caller has something to render.
    if cancel.load(Ordering::Relaxed) {
        let report = finish_report(
            config,
            started_unix,
            started_instant,
            results,
            hosts_by_ip,
            warnings,
            true,
            &HashMap::new(),
        );
        emit(
            &tx,
            &notify,
            ScanEvent::Finished {
                report: report.clone(),
            },
        );
        return Ok(report);
    }

    emit(
        &tx,
        &notify,
        event(
            ScanPhase::Scanning,
            format!(
                "Taranıyor: {} host × {} port {}",
                resolved.ips.len(),
                ports.total(),
                protocol_label(&config)
            ),
        ),
    );

    let total = (resolved.ips.len() as u64) * (ports.total() as u64);
    // Each factor passed validation on its own; the product is what can still blow
    // the budget, so it is checked here before a single job is queued.
    if total > MAX_JOBS {
        let message = format!(
            "tarama çok büyük: {} host × {} port = {total} prob (sınır {MAX_JOBS}); hedef aralığını veya port listesini daraltın",
            resolved.ips.len(),
            ports.total()
        );
        failure(&tx, &notify, message.clone());
        return Err(message);
    }
    emit(&tx, &notify, ScanEvent::Progress { done: 0, total });

    let mut done0 = 0u64;
    if config.syn_scan && !ports.tcp.is_empty() {
        emit(
            &tx,
            &notify,
            event(ScanPhase::Scanning, "SYN (yarım açık) tarama…"),
        );
        let mut syn_jobs = JoinSet::new();
        let mut syn_iter = resolved.ips.iter().copied();
        // SYN probes run as blocking tasks over raw sockets, so they get their own
        // much lower ceiling instead of the configured concurrency.
        let syn_limit = config.concurrency.clamp(1, 16);
        loop {
            while syn_jobs.len() < syn_limit && !cancel.load(Ordering::Relaxed) {
                match syn_iter.next() {
                    Some(ip) => {
                        if !ip.is_ipv4() {
                            // SYN uses IPv4 raw packets; do not fail the whole
                            // scan just because a hostname resolved to IPv6.
                            let w = format!("{ip}: SYN taraması IPv6 desteklemiyor, atlandı");
                            emit(&tx, &notify, ScanEvent::Warning(w.clone()));
                            warnings.push(w);
                            continue;
                        }
                        let tcp_ports = ports.tcp.clone();
                        let timeout = config.timeout_ms;
                        syn_jobs.spawn_blocking(move || {
                            (ip, crate::synscan::syn_scan_ip(ip, &tcp_ports, timeout))
                        });
                    }
                    None => break,
                }
            }
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if syn_jobs.is_empty() {
                break;
            }
            match syn_jobs.join_next().await {
                Some(Ok((ip, Ok(list)))) => {
                    let hostname = resolved.names.get(&ip).cloned();
                    for sr in list {
                        done0 += 1;
                        let (reason, mut result) = match sr.state {
                            PortState::Open => (
                                "syn-ack",
                                PortResult {
                                    host: ip,
                                    hostname: hostname.clone(),
                                    port: sr.port,
                                    protocol: Protocol::Tcp,
                                    state: PortState::Open,
                                    reason: "syn-ack".into(),
                                    service: None,
                                    banner: None,
                                    scripts: Vec::new(),
                                    latency_ms: None,
                                },
                            ),
                            PortState::Closed => (
                                "rst",
                                PortResult {
                                    host: ip,
                                    hostname: hostname.clone(),
                                    port: sr.port,
                                    protocol: Protocol::Tcp,
                                    state: PortState::Closed,
                                    reason: "rst".into(),
                                    service: None,
                                    banner: None,
                                    scripts: Vec::new(),
                                    latency_ms: None,
                                },
                            ),
                            other => (
                                "no response (timeout)",
                                PortResult {
                                    host: ip,
                                    hostname: hostname.clone(),
                                    port: sr.port,
                                    protocol: Protocol::Tcp,
                                    state: other,
                                    reason: "no response (timeout)".into(),
                                    service: None,
                                    banner: None,
                                    scripts: Vec::new(),
                                    latency_ms: None,
                                },
                            ),
                        };
                        let _ = reason;
                        if result.state == PortState::Open && config.service_detection {
                            let job = ProbeJob {
                                host: ip,
                                hostname: hostname.clone(),
                                port: sr.port,
                                protocol: Protocol::Tcp,
                                timeout_ms: config.timeout_ms,
                                service_detection: true,
                                scripts: scripts.clone(),
                            };
                            let outcome = crate::probe::probe(job).await;
                            let enriched = PortResult::from_outcome(
                                &ProbeJob {
                                    host: ip,
                                    hostname: hostname.clone(),
                                    port: sr.port,
                                    protocol: Protocol::Tcp,
                                    timeout_ms: config.timeout_ms,
                                    service_detection: true,
                                    scripts: Vec::new(),
                                },
                                outcome,
                            );
                            result.service = enriched.service;
                            result.banner = enriched.banner;
                            result.scripts = enriched.scripts;
                            result.latency_ms = enriched.latency_ms;
                        }
                        if result.state.is_open_like() {
                            emit(
                                &tx,
                                &notify,
                                ScanEvent::Open {
                                    result: result.clone(),
                                },
                            );
                        }
                        results.push(result);
                    }
                }
                Some(Ok((_, Err(e)))) => {
                    failure(&tx, &notify, e.clone());
                    return Err(e);
                }
                Some(Err(_)) => {}
                None => break,
            }
        }
    }

    let mut jobs: Vec<ProbeJob> = Vec::with_capacity(total as usize);
    for ip in &resolved.ips {
        let hostname = resolved.names.get(ip).cloned();
        // TCP ports are skipped here when syn_scan is on because the SYN phase
        // already covered them; UDP jobs are built either way.
        for port in &ports.tcp {
            if config.syn_scan {
                break;
            }
            jobs.push(ProbeJob {
                host: *ip,
                hostname: hostname.clone(),
                port: *port,
                protocol: Protocol::Tcp,
                timeout_ms: config.timeout_ms,
                service_detection: config.service_detection,
                scripts: scripts.clone(),
            });
        }
        for port in &ports.udp {
            jobs.push(ProbeJob {
                host: *ip,
                hostname: hostname.clone(),
                port: *port,
                protocol: Protocol::Udp,
                timeout_ms: config.timeout_ms,
                service_detection: config.service_detection,
                scripts: scripts.clone(),
            });
        }
    }

    let mut iter = jobs.into_iter();
    let mut set: JoinSet<(ProbeJob, crate::probe::ProbeOutcome)> = JoinSet::new();
    let concurrency = config.concurrency.max(1);
    let mut done = done0;
    let mut last_progress = Instant::now();
    let mut cancelled = false;

    loop {
        while set.len() < concurrency && !cancel.load(Ordering::Relaxed) {
            match iter.next() {
                Some(job) => {
                    set.spawn(async move {
                        let outcome = probe(job.clone()).await;
                        (job, outcome)
                    });
                }
                None => break,
            }
        }
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        if set.is_empty() {
            break;
        }
        match set.join_next().await {
            Some(Ok((job, outcome))) => {
                done += 1;
                let result = PortResult::from_outcome(&job, outcome);
                if result.state.is_open_like() {
                    emit(
                        &tx,
                        &notify,
                        ScanEvent::Open {
                            result: result.clone(),
                        },
                    );
                }
                if let Some(entry) = hosts_by_ip.get_mut(&job.host) {
                    if entry.0.is_none() && job.hostname.is_some() {
                        entry.0 = job.hostname.clone();
                    }
                }
                results.push(result);
                // Throttled to one event per 50 ms (plus the closing one) so a fast
                // scan cannot flood the UI channel.
                if last_progress.elapsed() >= Duration::from_millis(50) || done == total {
                    last_progress = Instant::now();
                    emit(&tx, &notify, ScanEvent::Progress { done, total });
                }
            }
            Some(Err(_)) => {
                // A task panicked or was cancelled at the task level; count it.
                done += 1;
            }
            None => break,
        }
    }

    // Cancellation path: no new probes are spawned, and the ones still queued are
    // aborted and awaited so no task outlives the report.
    if cancelled {
        set.abort_all();
        while set.join_next().await.is_some() {}
    }

    // Best-effort TTL-based OS guess per host; a failed or timed-out guess is
    // simply absent from the report. A bounded window of 32 keeps this phase short.
    let mut os_guesses: HashMap<std::net::IpAddr, String> = HashMap::new();
    if config.os_detection && !resolved.ips.is_empty() {
        emit(
            &tx,
            &notify,
            event(ScanPhase::Finishing, "OS tahmini yapılıyor…"),
        );
        let mut guesses = JoinSet::new();
        let mut iter = resolved.ips.iter().copied();
        loop {
            while guesses.len() < 32 && !cancel.load(Ordering::Relaxed) {
                match iter.next() {
                    Some(ip) => {
                        let timeout = config.timeout_ms;
                        guesses.spawn(async move {
                            (ip, crate::os_fingerprint::guess(ip, timeout).await)
                        });
                    }
                    None => break,
                }
            }
            match guesses.join_next().await {
                Some(Ok((ip, Some(g)))) => {
                    os_guesses.insert(ip, g.label);
                }
                Some(_) => {}
                None => break,
            }
        }
    }

    emit(
        &tx,
        &notify,
        event(ScanPhase::Finishing, "Rapor hazırlanıyor…"),
    );

    let limited = results
        .iter()
        .filter(|r| r.reason == crate::probe::LOCAL_LIMIT)
        .count();
    if limited > 0 {
        let warning = format!(
            "{limited} port yerel kaynak sınırı yüzünden taranamadı; eşzamanlılığı düşürün"
        );
        warnings.push(warning.clone());
        emit(&tx, &notify, ScanEvent::Warning(warning));
    }

    // Deterministic report order: host, then port, then protocol.
    results.sort_by(|a, b| {
        a.host
            .cmp(&b.host)
            .then(a.port.cmp(&b.port))
            .then(a.protocol.as_str().cmp(b.protocol.as_str()))
    });

    let report = finish_report(
        config,
        started_unix,
        started_instant,
        results,
        hosts_by_ip,
        warnings,
        cancelled,
        &os_guesses,
    );

    emit(
        &tx,
        &notify,
        ScanEvent::Finished {
            report: report.clone(),
        },
    );
    Ok(report)
}

fn protocol_label(config: &ScanConfig) -> String {
    match (config.tcp, config.udp) {
        (true, true) => "TCP+UDP".into(),
        (true, false) => "TCP".into(),
        (false, true) => "UDP".into(),
        (false, false) => "none".into(),
    }
}

/// Build the report. Host rows come from `hosts_by_ip`; probe and open counts are
/// derived from `results`, and any TCP port that answered (open or refused) is
/// enough to promote its host to `Up`.
#[allow(clippy::too_many_arguments)]
fn finish_report(
    config: ScanConfig,
    started_unix: u64,
    started_instant: Instant,
    results: Vec<PortResult>,
    hosts_by_ip: BTreeMap<std::net::IpAddr, (Option<String>, HostStatus)>,
    warnings: Vec<String>,
    cancelled: bool,
    os_guesses: &HashMap<std::net::IpAddr, String>,
) -> ScanReport {
    let mut open_per_host: HashMap<std::net::IpAddr, usize> = HashMap::new();
    let mut probed_per_host: HashMap<std::net::IpAddr, usize> = HashMap::new();
    for r in &results {
        *probed_per_host.entry(r.host).or_insert(0) += 1;
        if r.state.is_open_like() {
            *open_per_host.entry(r.host).or_insert(0) += 1;
        }
    }
    // An answer is proof of life, refusal included: a closed TCP port still means
    // the host replied, so it outranks a discovery probe that timed out.
    let mut hosts_by_ip = hosts_by_ip;
    for r in &results {
        if r.protocol == Protocol::Tcp && matches!(r.state, PortState::Open | PortState::Closed) {
            if let Some(entry) = hosts_by_ip.get_mut(&r.host) {
                entry.1 = HostStatus::Up;
            }
        }
    }
    let hosts = hosts_by_ip
        .into_iter()
        .map(|(ip, (hostname, status))| HostSummary {
            host: ip,
            hostname,
            status,
            os_guess: os_guesses.get(&ip).cloned(),
            open_ports: open_per_host.get(&ip).copied().unwrap_or(0),
            probed_ports: probed_per_host.get(&ip).copied().unwrap_or(0),
        })
        .collect();
    ScanReport {
        tool: TOOL_NAME.into(),
        version: TOOL_VERSION.into(),
        started_unix,
        finished_unix: now_unix(),
        duration_ms: started_instant.elapsed().as_millis() as u64,
        targets: config.targets,
        ports: config.ports,
        results,
        hosts,
        warnings,
        cancelled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_scan_returns_a_marked_report() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move { while listener.accept().await.is_ok() {} });
            let config = ScanConfig {
                targets: "127.0.0.1".into(),
                ports: port.to_string(),
                service_detection: false,
                dns_lookup: false,
                ..Default::default()
            };
            let (tx, _rx) = std::sync::mpsc::channel();
            let cancel = Arc::new(AtomicBool::new(true));
            let report = run_scan(config, tx, Arc::new(|| {}), cancel).await.unwrap();
            assert!(report.cancelled, "report must be flagged cancelled");
        });
    }

    #[test]
    fn validation_rejects_bad_input() {
        let mut config = ScanConfig {
            targets: "".into(),
            ..Default::default()
        };
        assert!(validate(&config).is_err());
        config.targets = "127.0.0.1".into();
        config.ports = "1-1024".into();
        config.tcp = false;
        config.udp = false;
        assert!(validate(&config).is_err());
    }
}
