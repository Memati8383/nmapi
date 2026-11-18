//! Per-port TCP/UDP probing plus lightweight service detection. Constraint:
//! detection is passive-first and strictly bounded by `timeout_ms`, and nothing
//! here validates certificates or completes a TLS handshake.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::services::{guess_from_banner, service_name};
use crate::types::{
    HostStatus, PortResult, PortState, Protocol, ServiceInfo, ServiceSource, TOOL_VERSION,
};

#[derive(Clone)]
pub struct ProbeJob {
    pub host: IpAddr,
    pub hostname: Option<String>,
    pub port: u16,
    pub protocol: Protocol,
    pub timeout_ms: u64,
    pub service_detection: bool,
    pub scripts: Vec<String>,
}

#[derive(Debug)]
pub struct ProbeOutcome {
    pub state: PortState,
    pub reason: String,
    pub service: Option<ServiceInfo>,
    pub banner: Option<String>,
    pub scripts: Vec<crate::types::ScriptFinding>,
    pub latency_ms: Option<u64>,
}

impl ProbeOutcome {
    fn simple(state: PortState, reason: &str, latency_ms: Option<u64>) -> Self {
        Self {
            state,
            reason: reason.to_string(),
            service: None,
            banner: None,
            scripts: Vec::new(),
            latency_ms,
        }
    }
}

/// Ports treated as HTTP-ish: they wait for a client request, so passive banner
/// reads are shortened and an HTTP probe still runs when no banner arrived.
pub fn http_like_port(port: u16) -> bool {
    matches!(
        port,
        80 | 81
            | 443
            | 4443
            | 3000
            | 3128
            | 4567
            | 5000
            | 5984
            | 7001
            | 8000
            | 8008
            | 8080
            | 8081
            | 8086
            | 8088
            | 8090
            | 8123
            | 8181
            | 8443
            | 8888
            | 9000
            | 9001
            | 9090
            | 9443
            | 10000
            | 15672
            | 50000
    )
}

/// Ports that normally answer with TLS first, so a bare ClientHello is tried
/// before any plaintext probe.
fn tls_like_port(port: u16) -> bool {
    matches!(
        port,
        443 | 465
            | 563
            | 636
            | 853
            | 989
            | 990
            | 992
            | 993
            | 994
            | 995
            | 5061
            | 8443
            | 9443
            | 4443
            | 6443
    )
}

/// Probe one port and classify it. Each connect attempt is bounded by
/// `timeout_ms`; local resource-limit errors are retried with linear backoff,
/// and a timeout is reported as `Filtered` rather than as an error.
pub async fn probe(job: ProbeJob) -> ProbeOutcome {
    match job.protocol {
        Protocol::Tcp => probe_tcp(job).await,
        Protocol::Udp => probe_udp(job).await,
    }
}

pub const LOCAL_LIMIT: &str = "local resource limit";

/// True when the failure is local resource exhaustion rather than a signal
/// from the target.
fn is_local_limit(err: &std::io::Error) -> bool {
    // Windows: WSAEMFILE/WSAENOBUFS. Linux: ENFILE/EMFILE/EADDRNOTAVAIL/ENOBUFS.
    // Other Unix: ENFILE/EMFILE/EADDRNOTAVAIL/ENOBUFS with BSD errno numbers.
    let codes: &[i32] = if cfg!(windows) {
        &[10024, 10055]
    } else if cfg!(target_os = "linux") {
        &[23, 24, 99, 105]
    } else {
        &[23, 24, 49, 55]
    };
    err.raw_os_error().is_some_and(|c| codes.contains(&c))
}

async fn probe_tcp(job: ProbeJob) -> ProbeOutcome {
    let addr = SocketAddr::new(job.host, job.port);
    let mut attempt = 0;
    // A saturated local stack fails fast; retry so a busy scanner does not turn
    // resource exhaustion into false negative results.
    let (started, connect) = loop {
        let started = Instant::now();
        let connect = tokio::time::timeout(
            Duration::from_millis(job.timeout_ms),
            TcpStream::connect(addr),
        )
        .await;
        match &connect {
            Ok(Err(e)) if is_local_limit(e) && attempt < 6 => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(100 * attempt)).await;
            }
            _ => break (started, connect),
        }
    };

    let mut stream = match connect {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            let latency = started.elapsed().as_millis() as u64;
            let (state, reason) = classify_connect_error(&err);
            return ProbeOutcome::simple(state, reason, Some(latency));
        }
        Err(_) => {
            let latency = started.elapsed().as_millis() as u64;
            return ProbeOutcome::simple(
                PortState::Filtered,
                "no response (timeout)",
                Some(latency),
            );
        }
    };
    let latency = started.elapsed().as_millis() as u64;

    let scripts = if job.scripts.is_empty() {
        Vec::new()
    } else {
        crate::scripts::run_scripts(job.host, job.port, &job.scripts, job.timeout_ms).await
    };

    if !job.service_detection {
        return ProbeOutcome {
            state: PortState::Open,
            reason: "syn-ack/connected".into(),
            service: None,
            banner: None,
            scripts,
            latency_ms: Some(latency),
        };
    }

    // The port is already known open, so detection gets its own budget clamped
    // to 0.3-2 s regardless of the port-scan timeout.
    let budget =
        Duration::from_millis(job.timeout_ms.clamp(300, 2000)).max(Duration::from_millis(500));
    let detection = detect_tcp(&mut stream, &job, budget).await;

    ProbeOutcome {
        state: PortState::Open,
        reason: "syn-ack/connected".into(),
        service: detection.service,
        banner: detection.banner,
        scripts,
        latency_ms: Some(latency),
    }
}

#[derive(Default)]
struct Detection {
    service: Option<ServiceInfo>,
    banner: Option<String>,
}

fn absorb(detection: &mut Detection, service: Option<ServiceInfo>, raw: &[u8]) {
    if let Some(service) = service {
        if detection.service.is_none()
            || service.source == ServiceSource::Banner
            || service.source == ServiceSource::Tls
        {
            // Keep an already-more-specific guess if the new one is generic.
            let generic = service.product.is_none() && service.version.is_none();
            let existing_specific = detection
                .service
                .as_ref()
                .is_some_and(|s| s.product.is_some() || s.version.is_some());
            if generic && existing_specific {
                return;
            }
            detection.service = Some(service);
        }
    }
    if detection.banner.is_none() && !raw.is_empty() {
        detection.banner = Some(crate::services::truncate_single_line(
            &String::from_utf8_lossy(raw),
            160,
        ));
    }
}

async fn detect_tcp(stream: &mut TcpStream, job: &ProbeJob, budget: Duration) -> Detection {
    let host = job.host;
    let port = job.port;
    let mut detection = Detection::default();
    let deadline = Instant::now() + budget;

    // Order is deliberate: TLS-first ports answer with a ServerHello before any
    // request, prompt-based services need a push, HTTP-ish ports wait for the
    // client to speak first.
    if tls_like_port(port) {
        if let Some(d) = tls_probe(host, port, job.timeout_ms, job.hostname.as_deref()).await {
            detection.service = Some(d);
            if detection.banner.is_none() {
                detection.banner = Some("TLS handshake succeeded".into());
            }
            return detection;
        }
    }

    // Prompt-based services: Redis answers PING and memcached answers `stats`
    // without authentication, so this fingerprints them without guessing the port.
    if port == 6379 {
        // RESP array holding a single bulk string: PING.
        if let Some(raw) = send_and_read(
            stream,
            b"*1\r\n$4\r\nPING\r\n",
            1024,
            Duration::from_millis(400),
        )
        .await
        {
            absorb(
                &mut detection,
                guess_from_banner(port, &lossy_text(&raw)),
                &raw,
            );
        }
    } else if port == 11211 {
        // memcached text protocol: `stats` dumps version and uptime lines.
        if let Some(raw) =
            send_and_read(stream, b"stats\r\n", 2048, Duration::from_millis(400)).await
        {
            absorb(
                &mut detection,
                guess_from_banner(port, &lossy_text(&raw)),
                &raw,
            );
        }
    }

    // Passive read for services that greet first (SSH, FTP, SMTP, MySQL, VNC).
    if detection.service.is_none() && detection.banner.is_none() {
        // Web ports expect the client to speak first; give everything else the
        // full detection budget to send a banner.
        let passive = if http_like_port(port) {
            Instant::now() + Duration::from_millis(220)
        } else {
            deadline
        };
        let raw = read_for(stream, 2048, passive, Duration::from_millis(220)).await;
        if !raw.is_empty() {
            detect_raw(&raw, port, &mut detection);
        }
    }

    if detection.service.is_none() || (http_like_port(port) && detection.banner.is_none()) {
        // Only a hostname that is safe to echo into a Host header is used.
        let sni_name = job.hostname.as_deref().filter(|n| {
            n.chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-".contains(c))
        });
        let host_header = match sni_name {
            Some(name) => name.to_string(),
            None => match host {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            },
        };
        // HTTP/1.0 with `Connection: close` makes the server close the socket
        // after one response, so the read loop ends on EOF instead of the deadline.
        let request = format!(
            "GET / HTTP/1.0\r\nHost: {}\r\nUser-Agent: nmapi/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            host_header, TOOL_VERSION
        );
        if let Some(raw) =
            send_and_read(stream, request.as_bytes(), 4096, Duration::from_millis(700)).await
        {
            if !raw.is_empty() {
                let text = lossy_text(&raw);
                let mut service = guess_from_banner(port, &text);
                if let Some(title) = extract_html_title(&text) {
                    if let Some(s) = service.as_mut() {
                        s.extrainfo = Some(title);
                    }
                }
                absorb(&mut detection, service, &raw);
            }
        }
    }

    // Last resort: a bare ClientHello still identifies TLS on an unknown port.
    if detection.service.is_none() {
        if let Some(tls) = tls_probe(host, port, job.timeout_ms, job.hostname.as_deref()).await {
            detection.service = Some(tls);
            detection.banner = Some("TLS handshake succeeded".into());
        }
    }

    detection
}

fn detect_raw(raw: &[u8], port: u16, detection: &mut Detection) {
    // 0x16 is a TLS handshake record; 0x03 is the legacy record version major.
    if raw.first() == Some(&0x16) && raw.get(1) == Some(&0x03) {
        detection.service = Some(ServiceInfo {
            name: Some("ssl".into()),
            product: None,
            version: None,
            extrainfo: Some("TLS".into()),
            tunnel: None,
            cpe: Vec::new(),
            source: ServiceSource::Tls,
        });
        detection.banner = Some("TLS ServerHello".into());
        return;
    }
    if let Some(svc) = crate::services::mysql_greeting(raw) {
        detection.banner = svc.version.as_ref().map(|v| format!("MySQL {v}"));
        detection.service = Some(svc);
        return;
    }
    let text = lossy_text(raw);
    if let Some(mut svc) = guess_from_banner(port, &text) {
        if let Some(title) = extract_html_title(&text) {
            svc.extrainfo = Some(title);
        }
        detection.service = Some(svc);
    }
    detection.banner = Some(text.trim().to_string());
}

fn lossy_text(bytes: &[u8]) -> String {
    // Control bytes other than whitespace would leak into banners as raw escapes.
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .collect()
}

fn extract_html_title(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let start = lower.find("<title>")?;
    let after = start + "<title>".len();
    let end = lower[after..].find("</title>")? + after;
    let title = text.get(after..end)?.trim();
    if title.is_empty() {
        None
    } else {
        Some(crate::services::truncate_single_line(title, 80))
    }
}

/// Read until `max` bytes arrive, `deadline` passes, or `idle` elapses after the
/// last chunk; returns at most `max` bytes and never blocks past `deadline`.
async fn read_for(
    stream: &mut TcpStream,
    max: usize,
    deadline: Instant,
    idle: Duration,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        if out.len() >= max {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        // Wait up to the deadline for the first byte, then only the idle gap so a
        // chatty server cannot hold the probe open.
        let left = deadline.saturating_duration_since(now);
        let wait = if out.is_empty() { left } else { left.min(idle) };
        match tokio::time::timeout(wait, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() >= max {
                    break;
                }
            }
            Ok(Err(_)) => break,
            Err(_) => break,
        }
    }
    out.truncate(max);
    out
}

/// Write `payload` then read for at most `max` bytes; `None` only when the write
/// fails, an empty `Some` means the peer sent nothing.
async fn send_and_read(
    stream: &mut TcpStream,
    payload: &[u8],
    max: usize,
    timeout: Duration,
) -> Option<Vec<u8>> {
    stream.write_all(payload).await.ok()?;
    let data = read_for(
        stream,
        max,
        Instant::now() + timeout,
        Duration::from_millis(180),
    )
    .await;
    Some(data)
}

fn classify_connect_error(err: &std::io::Error) -> (PortState, &'static str) {
    // Connection refused and "host unreachable" are definitive; permission issues are not.
    if is_local_limit(err) {
        return (PortState::Unknown, LOCAL_LIMIT);
    }
    match err.kind() {
        std::io::ErrorKind::ConnectionRefused => (PortState::Closed, "connection refused"),
        std::io::ErrorKind::TimedOut => (PortState::Filtered, "connection timed out"),
        std::io::ErrorKind::PermissionDenied => (
            PortState::Filtered,
            "permission denied by the operating system",
        ),
        _ => {
            if let Some(code) = err.raw_os_error() {
                match code {
                    // 10061 WSAECONNREFUSED, 10060 WSAETIMEDOUT, 10065 WSAEHOSTUNREACH,
                    // 10051 WSAENETUNREACH, 10064 WSAEHOSTDOWN.
                    10061 => return (PortState::Closed, "connection refused"),
                    10060 => return (PortState::Filtered, "connection timed out"),
                    10065 | 10051 | 10064 => return (PortState::Filtered, "host unreachable"),
                    _ => {}
                }
            }
            (PortState::Filtered, "connect failed")
        }
    }
}

/// Confirm TLS by sending a bare ClientHello and inspecting the first reply
/// record. Does not validate certificates or complete the handshake; `None` on
/// any non-TLS or stalled reply.
async fn tls_probe(
    host: IpAddr,
    port: u16,
    timeout_ms: u64,
    name: Option<&str>,
) -> Option<ServiceInfo> {
    // Deliberately no TLS stack: a full handshake would add a dependency only to
    // learn the same version the ServerHello already carries.
    let addr = SocketAddr::new(host, port);
    let mut stream =
        tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr))
            .await
            .ok()?
            .ok()?;
    let hello = client_hello(name);
    // A failed write usually means the peer speaks something else; the read below rejects it.
    let _ = tokio::time::timeout(Duration::from_millis(500), stream.write_all(&hello)).await;
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    // 0x16 = handshake record, 0x03 = TLS record version major.
    if n < 3 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let base = service_name(port, Protocol::Tcp);
    let name = match base.as_deref() {
        Some("https") | Some("https-alt") | Some("http") => "http".to_string(),
        Some(other) => other.to_string(),
        None => "ssl".to_string(),
    };
    let version = server_hello_version(&buf[..n]);
    Some(ServiceInfo {
        name: Some(name),
        product: None,
        version: version.map(|v| v.to_string()),
        extrainfo: None,
        tunnel: Some("ssl".into()),
        cpe: Vec::new(),
        source: ServiceSource::Tls,
    })
}

/// Build a ClientHello offering TLS 1.2 and 1.3. The key_share extension is
/// empty on purpose: a TLS 1.3 server then answers with HelloRetryRequest, which
/// is still a ServerHello record and therefore readable by our parser.
fn client_hello(name: Option<&str>) -> Vec<u8> {
    fn ext(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    let mut exts = Vec::new();
    // SNI is only sent for a real hostname; IP literals would be rejected.
    if let Some(name) = name {
        // server_name: list length, name_type 0 (host_name), then the name bytes.
        let mut sni = ((name.len() + 3) as u16).to_be_bytes().to_vec();
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name.as_bytes());
        ext(&mut exts, 0, &sni);
    }
    // supported_groups: x25519 (0x001d), secp256r1 (0x0017), secp384r1 (0x0018).
    ext(&mut exts, 10, &[0, 6, 0, 0x1d, 0, 0x17, 0, 0x18]);
    // ec_point_formats: one format, uncompressed.
    ext(&mut exts, 11, &[1, 0]);
    // signature_algorithms: ecdsa/rsa_pss/rsa_pkcs1 over sha256..512, plus ecdsa_sha1.
    ext(
        &mut exts,
        13,
        &[0, 16, 4, 3, 5, 3, 8, 4, 8, 5, 8, 6, 4, 1, 5, 1, 2, 1],
    );
    // supported_versions: TLS 1.3 (0x0304), TLS 1.2 (0x0303).
    ext(&mut exts, 43, &[4, 3, 4, 3, 3]);
    // key_share: empty list; see the doc comment for why.
    ext(&mut exts, 51, &[0, 0]);

    let ciphers: [u16; 12] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x002f,
        0x0035,
    ];
    // ClientHello body: legacy_version 0x0303, 32-byte random (a constant is fine
    // because the handshake is never finished), empty session_id, cipher list.
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0x5a; 32]);
    body.push(0);
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    // TLS 1.3 suites first, then ECDHE AEAD/CBC, then RSA fallbacks.
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // TLS record: 0x16 handshake, 0x0301 record version, length covering the
    // 4-byte handshake header plus body; handshake type 1 = ClientHello.
    let mut record = vec![0x16, 3, 1];
    record.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
    record.extend_from_slice(&[1, 0]);
    record.extend_from_slice(&(body.len() as u16).to_be_bytes());
    record.extend_from_slice(&body);
    record
}

/// Read the negotiated version from a ServerHello record. TLS 1.3 keeps
/// legacy_version at 0x0303 and puts the real version in extension 43, so the
/// extension block is scanned when present.
fn server_hello_version(b: &[u8]) -> Option<&'static str> {
    // Record byte 5 is the handshake type; 2 is ServerHello.
    if b.get(5) != Some(&2) {
        return None;
    }
    let word = |i: usize| Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]));
    // ServerHello layout: version at 9, session_id length at 43; skip the
    // cipher suite (2), compression (1) and the 2-byte extensions length.
    let mut version = word(9)?;
    let mut i = 44 + *b.get(43)? as usize + 3 + 2;
    while let (Some(kind), Some(len)) = (word(i), word(i + 2)) {
        if kind == 43 {
            version = word(i + 4)?;
            break;
        }
        i += 4 + len as usize;
    }
    match version {
        0x0301 => Some("TLSv1.0"),
        0x0302 => Some("TLSv1.1"),
        0x0303 => Some("TLSv1.2"),
        0x0304 => Some("TLSv1.3"),
        _ => None,
    }
}

async fn probe_udp(job: ProbeJob) -> ProbeOutcome {
    // A connected UDP socket must be bound in the target's address family.
    let bind: SocketAddr = if job.host.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let socket = match UdpSocket::bind(bind).await {
        Ok(s) => s,
        Err(e) => {
            return ProbeOutcome::simple(PortState::Unknown, &format!("udp socket: {e}"), None)
        }
    };
    let addr = SocketAddr::new(job.host, job.port);
    if let Err(e) = socket.connect(addr).await {
        return ProbeOutcome::simple(PortState::Unknown, &format!("udp connect: {e}"), None);
    }

    let payload = udp_payload(job.port);
    let started = Instant::now();
    if let Err(e) = socket.send(&payload).await {
        if let Some(code) = e.raw_os_error() {
            // Windows surfaces a queued ICMP port-unreachable as 10054 (WSAECONNRESET).
            if code == 10054 || e.kind() == std::io::ErrorKind::ConnectionRefused {
                return ProbeOutcome::simple(PortState::Closed, "port unreachable", None);
            }
        }
        return ProbeOutcome::simple(PortState::Unknown, &format!("udp send: {e}"), None);
    }

    let mut buf = [0u8; 4096];
    match tokio::time::timeout(Duration::from_millis(job.timeout_ms), socket.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            let latency = started.elapsed().as_millis() as u64;
            let raw = &buf[..n];
            let text = lossy_text(raw);
            let mut service = guess_from_banner(job.port, &text);
            if job.port == 53 {
                service = Some(ServiceInfo {
                    name: Some("domain".into()),
                    product: Some("DNS responder".into()),
                    version: None,
                    extrainfo: None,
                    tunnel: None,
                    cpe: Vec::new(),
                    source: ServiceSource::Banner,
                });
            }
            ProbeOutcome {
                state: PortState::Open,
                reason: "udp response received".into(),
                service,
                banner: Some(crate::services::truncate_single_line(&text, 160)),
                scripts: Vec::new(),
                latency_ms: Some(latency),
            }
        }
        Ok(Err(e)) => {
            let latency = started.elapsed().as_millis() as u64;
            // ICMP port unreachable arrives as ECONNREFUSED (or 10054); silence is open|filtered.
            if e.kind() == std::io::ErrorKind::ConnectionRefused || e.raw_os_error() == Some(10054)
            {
                ProbeOutcome::simple(PortState::Closed, "icmp port unreachable", Some(latency))
            } else {
                ProbeOutcome::simple(PortState::OpenFiltered, "no response", Some(latency))
            }
        }
        Err(_) => {
            let latency = started.elapsed().as_millis() as u64;
            ProbeOutcome::simple(PortState::OpenFiltered, "no response", Some(latency))
        }
    }
}

/// Well-known UDP ports that elicit a reply with a content-bearing probe.
/// Empty payloads (all other ports) can still produce an ICMP unreachable on a
/// closed port, but no positive application response.
pub fn udp_probe_ports() -> &'static [u16] {
    &[
        53, 67, 69, 123, 137, 161, 500, 1900, 3478, 5060, 5353, 11211,
    ]
}

fn udp_payload(port: u16) -> Vec<u8> {
    match port {
        53 => {
            // DNS query: id 0x1234, flags 0x0100 (RD), one question for
            // example.com type A (1), class IN (1).
            vec![
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
                b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
                0x01,
            ]
        }
        67 | 68 => {
            // DHCPDISCOVER: op=1, htype=1 (Ethernet), hlen=6, xid=1, then the
            // rest of the 236-byte BOOTP header and 64 zero bytes of options.
            // Only a DHCP server listens on 67 and answers.
            vec![
                0x01, 0x01, 0x06, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00,
            ]
        }
        69 => {
            // TFTP RRQ (opcode 1) for "boot" in "octet" mode, both NUL-terminated.
            let mut v = vec![0, 1];
            v.extend_from_slice(b"boot octet ");
            v
        }
        123 => {
            // SNTP client request: 48-byte packet, first byte 0x1b is LI=0,
            // version 4, mode 3 (client).
            let mut v = vec![0x1b];
            v.resize(48, 0);
            v
        }
        137 => {
            // NBNS wildcard query for "*": the 32-byte name field holds
            // first-level encoded characters where 0x43 0x4b is "C" "K" = '*'.
            let mut v = vec![
                0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            let mut name = [b' '; 32];
            for (i, b) in name.iter_mut().enumerate() {
                *b = if i % 2 == 0 { 0x43 } else { 0x4b };
            }
            v.extend_from_slice(&[32]);
            v.extend_from_slice(&name);
            v.extend_from_slice(&[0, 0, 0x21, 0, 1]);
            v
        }
        161 => {
            // SNMPv1 GET for sysDescr.0 (OID 1.3.6.1.2.1.1.5.0) with community
            // "public"; BER-encoded, request id 0x12345678.
            let mut v = vec![
                0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c',
            ];
            v.extend_from_slice(&[
                0xa0, 0x19, 0x02, 0x04, 0x12, 0x34, 0x56, 0x78, 0x02, 0x01, 0x00,
            ]);
            v.extend_from_slice(&[
                0x02, 0x01, 0x00, 0x30, 0x0b, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x06, 0x01, 0x02, 0x01,
                0x05, 0x00,
            ]);
            v
        }
        500 => {
            // Minimal 28-byte IKE header: fixed placeholder cookies at [4..12] and
            // the header length (28) at [24..28]. No payload follows, so only an
            // ISAKMP responder will answer at all.
            let mut v = vec![0u8; 28];
            v[0] = 0x01;
            v[1] = 0x02;
            v[2] = 0x00;
            v[3] = 0x00;
            v[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes()); // initiator cookie
            v[8..12].copy_from_slice(&0x5566_7788u32.to_be_bytes()); // responder cookie
            v[28..28].copy_from_slice(&[]);
            v.truncate(28);
            let length = 28u32.to_be_bytes();
            v[24..28].copy_from_slice(&length);
            v
        }
        1900 => {
            // SSDP M-SEARCH to the IPv4 multicast group 239.255.255.250:1900;
            // MX: 1 asks devices to spread replies over one second.
            let mut v = Vec::new();
            v.extend_from_slice(b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\nMX: 1\r\n\r\n");
            v
        }
        3478 => {
            // STUN binding request: 20-byte header, type 0x0001, magic cookie
            // 0x2112a442, 4-byte transaction id, no attributes.
            let mut v = vec![0x00, 0x01, 0x00, 0x00];
            v.extend_from_slice(&0x2112_a442u32.to_be_bytes());
            v.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
            v
        }
        5060 => {
            // SIP OPTIONS; branch carries the RFC 3261 magic cookie z9hG4bK and
            // Max-Forwards: 0 stops proxies from forwarding the request.
            let mut v = Vec::new();
            v.extend_from_slice(b"OPTIONS sip:localhost SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKnmapi\r\nMax-Forwards: 0\r\nFrom: <sip:nmapi@localhost>;tag=1\r\nTo: <sip:localhost>\r\nCall-ID: nmapi@localhost\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n");
            v
        }
        5353 => {
            // mDNS PTR query for _services._dns-sd._udp.local; the literal below
            // embeds raw label-length bytes instead of dots, so it is not printable.
            let mut v = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            v.extend_from_slice(b"	_services_dns-sd_udplocal ");
            v.extend_from_slice(&[0, 12, 0, 1]); // PTR, IN
            v
        }
        11211 => {
            // memcached stats.
            let mut v = Vec::new();
            v.extend_from_slice(b"stats\r\n");
            v
        }
        _ => Vec::new(),
    }
}

/// Host discovery via TCP connect. Nothing is reported "down": no answer only
/// means none of the probes were answered, which is not proof of absence.
pub async fn host_discovery(host: IpAddr, timeout_ms: u64) -> HostStatus {
    // Six common ports, each capped at 700 ms so a dead host cannot multiply the
    // caller's timeout by six.
    let ports = [80u16, 443, 22, 445, 3389, 8080];
    for port in ports {
        let addr = SocketAddr::new(host, port);
        let ok = tokio::time::timeout(
            Duration::from_millis(timeout_ms.min(700)),
            TcpStream::connect(addr),
        )
        .await;
        // A refused connection still proves the host answered.
        match ok {
            Ok(Ok(_)) => return HostStatus::Up,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                return HostStatus::Up
            }
            _ => {}
        }
    }
    HostStatus::Unknown
}

impl PortResult {
    pub fn from_outcome(job: &ProbeJob, outcome: ProbeOutcome) -> Self {
        // The port table only names services on open-like ports; closed ports
        // must not claim a well-known service just from their number.
        let base = if outcome.service.is_none() && outcome.state.is_open_like() {
            crate::services::port_service_info(job.port)
        } else {
            None
        };
        PortResult {
            host: job.host,
            hostname: job.hostname.clone(),
            port: job.port,
            protocol: job.protocol,
            state: outcome.state,
            reason: outcome.reason,
            service: outcome.service.or(base),
            banner: outcome.banner,
            scripts: outcome.scripts,
            latency_ms: outcome.latency_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_probes_are_non_empty_and_bounded() {
        for &port in udp_probe_ports() {
            let payload = udp_payload(port);
            assert!(!payload.is_empty(), "port {port} has no UDP probe payload");
            assert!(payload.len() <= 600, "port {port} payload too large");
        }
        assert!(udp_payload(9999).is_empty());
    }

    #[test]
    fn mdns_query_is_complete() {
        let q = udp_payload(5353);
        assert_eq!(q.len(), 46);
        assert!(q.ends_with(&[0, 0, 12, 0, 1]));
    }

    #[cfg(unix)]
    #[test]
    fn fd_exhaustion_is_not_filtered() {
        let e = std::io::Error::from_raw_os_error(24);
        assert_eq!(classify_connect_error(&e).0, PortState::Unknown);
    }

    #[test]
    fn closed_port_does_not_inherit_port_table_service() {
        let job = ProbeJob {
            host: "127.0.0.1".parse().unwrap(),
            hostname: None,
            port: 80,
            protocol: Protocol::Tcp,
            timeout_ms: 200,
            service_detection: false,
            scripts: Vec::new(),
        };
        let outcome = ProbeOutcome::simple(PortState::Closed, "connection refused", None);
        let result = PortResult::from_outcome(&job, outcome);
        assert!(
            result.service.is_none(),
            "closed port should not claim http"
        );
    }

    #[test]
    fn open_port_falls_back_to_port_table() {
        let job = ProbeJob {
            host: "127.0.0.1".parse().unwrap(),
            hostname: None,
            port: 80,
            protocol: Protocol::Tcp,
            timeout_ms: 200,
            service_detection: true,
            scripts: Vec::new(),
        };
        let outcome = ProbeOutcome::simple(PortState::Open, "connected", Some(1));
        let result = PortResult::from_outcome(&job, outcome);
        assert_eq!(
            result.service.as_ref().and_then(|s| s.name.as_deref()),
            Some("http")
        );
    }
}
