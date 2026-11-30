//! NSE-style post-detection scripts, each run against an open TCP port on its own
//! short-lived connection and returning one line. The constraint: every script is
//! read-only (GET only) and every failure becomes a finding, never an abort.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::types::{ScriptFinding, TOOL_VERSION};

// (id, description). Descriptions are shown in the UI, and the id set must stay in
// sync with the dispatch in run_one.
pub const SCRIPT_DEFS: &[(&str, &str)] = &[
    ("http-title", "HTTP ana sayfa başlığı ve durum kodu"),
    (
        "http-headers",
        "HTTP yanıt başlıkları (Server, Powered-By, tür)",
    ),
    ("http-robots", "robots.txt ilk satırları"),
    ("banner", "Ham ilk baytlar (banner)"),
];

pub fn script_ids() -> Vec<&'static str> {
    SCRIPT_DEFS.iter().map(|(id, _)| *id).collect()
}

/// Expand a script selection into ids in run order. `all` expands to every id in
/// `SCRIPT_DEFS` order, `none` is a no-op and duplicates are dropped; an unknown
/// name is a hard error listing the valid ids, so a typo never yields a silent
/// partial run.
pub fn resolve_scripts(input: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for name in input {
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        if name == "all" {
            for id in script_ids() {
                if !out.iter().any(|s| s == id) {
                    out.push(id.to_string());
                }
            }
            continue;
        }
        if name == "none" {
            continue;
        }
        if !script_ids().contains(&name) {
            return Err(format!(
                "bilinmeyen betik: {name} (geçerli: {})",
                script_ids().join(", ")
            ));
        }
        if !out.iter().any(|s| s == name) {
            out.push(name.to_string());
        }
    }
    Ok(out)
}

/// Run the requested scripts sequentially, in order. Timeouts are clamped to
/// 200..=5000 ms and each script gets the full value as its own deadline, so the
/// worst case for the batch is `names.len() * timeout`. Failures are reported as
/// findings prefixed with "error:" rather than aborting the remaining scripts.
pub async fn run_scripts(
    host: std::net::IpAddr,
    port: u16,
    names: &[String],
    timeout_ms: u64,
) -> Vec<ScriptFinding> {
    let mut out = Vec::new();
    // Lower bound keeps a near-zero timeout from turning every script into an
    // error; upper bound keeps one unresponsive port from stalling the scan.
    let timeout = Duration::from_millis(timeout_ms.clamp(200, 5000));
    for name in names {
        let deadline = timeout;
        let result = tokio::time::timeout(deadline, run_one(name, host, port, deadline)).await;
        let text = match result {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => format!("error: {e}"),
            Err(_) => "error: timeout".to_string(),
        };
        out.push(ScriptFinding {
            script: name.clone(),
            output: text,
        });
    }
    out
}

// Dispatch table for the ids declared in SCRIPT_DEFS.
async fn run_one(
    name: &str,
    host: std::net::IpAddr,
    port: u16,
    deadline: Duration,
) -> Result<String, String> {
    match name {
        "http-title" => http_title(host, port, deadline).await,
        "http-headers" => http_headers(host, port, deadline).await,
        "http-robots" => http_robots(host, port, deadline).await,
        "banner" => banner(host, port, deadline).await,
        other => Err(format!("unknown script {other}")),
    }
}

async fn connect(
    host: std::net::IpAddr,
    port: u16,
    deadline: Duration,
) -> Result<TcpStream, String> {
    match tokio::time::timeout(deadline, TcpStream::connect((host, port))).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timeout".into()),
    }
}

fn http_request(path: &str) -> String {
    format!(
        "GET {path} HTTP/1.0\r\nHost: localhost\r\nUser-Agent: nmapi/{TOOL_VERSION} (script)\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    )
}

async fn http_get(
    host: std::net::IpAddr,
    port: u16,
    path: &str,
    max: usize,
    deadline: Duration,
) -> Result<Vec<u8>, String> {
    let mut s = connect(host, port, deadline).await?;
    // HTTP/1.0 plus `Connection: close` on purpose: the server ends the response,
    // which is what terminates the read loop below.
    let req = http_request(path);
    s.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    // Bounded read: EOF, timeout, connection error or hitting `max` all end the
    // loop, so a chatty or hanging peer cannot grow the buffer or hold the scan.
    loop {
        match tokio::time::timeout(deadline, s.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= max {
                    break;
                }
            }
            _ => break,
        }
    }
    buf.truncate(max);
    Ok(buf)
}

// First line of a response, lossily decoded so non-UTF-8 bytes do not fail it.
fn status_line(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

async fn http_title(
    host: std::net::IpAddr,
    port: u16,
    deadline: Duration,
) -> Result<String, String> {
    let raw = http_get(host, port, "/", 8192, deadline).await?;
    if raw.is_empty() {
        return Err("empty response".into());
    }
    let text = String::from_utf8_lossy(&raw);
    let status = status_line(&raw);
    let title = extract_title(&text).unwrap_or_else(|| "(başlık yok)".into());
    Ok(format!("{} | {}", status, title))
}

async fn http_headers(
    host: std::net::IpAddr,
    port: u16,
    deadline: Duration,
) -> Result<String, String> {
    let raw = http_get(host, port, "/", 4096, deadline).await?;
    if raw.is_empty() {
        return Err("empty response".into());
    }
    let text = String::from_utf8_lossy(&raw);
    let mut parts = Vec::new();
    // Stop at the blank line that ends the header block, or after 40 lines.
    for line in text.lines().take(40) {
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("server:")
            || lower.starts_with("x-powered-by:")
            || lower.starts_with("content-type:")
            || lower.starts_with("location:")
            || lower.starts_with("via:")
        {
            parts.push(line.trim().to_string());
        }
    }
    if parts.is_empty() {
        return Ok("(başlık yok)".into());
    }
    Ok(parts.join(" ; "))
}

async fn http_robots(
    host: std::net::IpAddr,
    port: u16,
    deadline: Duration,
) -> Result<String, String> {
    let raw = http_get(host, port, "/robots.txt", 4096, deadline).await?;
    let text = String::from_utf8_lossy(&raw);
    let status = status_line(&raw);
    if !status.contains("200") {
        return Ok(format!("{status} — robots.txt yok"));
    }
    let body = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .map(|(_, b)| b)
        .unwrap_or(&text);
    let lines: Vec<&str> = body
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .take(5)
        .collect();
    if lines.is_empty() {
        Ok("(boş)".into())
    } else {
        Ok(lines.join(" | "))
    }
}

async fn banner(host: std::net::IpAddr, port: u16, deadline: Duration) -> Result<String, String> {
    let mut s = connect(host, port, deadline).await?;
    let mut buf = [0u8; 512];
    // A single read only: servers that wait for a client line are expected here, so
    // a timeout is treated as "no banner" rather than as a script error.
    match tokio::time::timeout(deadline, s.read(&mut buf)).await {
        Ok(Ok(0)) => Ok("(banner yok)".into()),
        Ok(Ok(n)) => {
            let text: String = String::from_utf8_lossy(&buf[..n])
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
            let cut: String = flat.chars().take(180).collect();
            Ok(if cut.is_empty() { "(boş)".into() } else { cut })
        }
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Ok("(banner yok)".into()),
    }
}

/// Extract `<title>` text, case-insensitively. Offsets are found in an ASCII
/// lowercased copy of the same length and then applied to the original string, so
/// `get` may legitimately return `None` if a range would split a multibyte char.
fn extract_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title>")? + "<title>".len();
    let end = lower[start..].find("</title>")? + start;
    let title = html.get(start..end)?.trim();
    if title.is_empty() {
        None
    } else {
        Some(crate::services::truncate_single_line(title, 80))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_names_and_reject_unknown() {
        let got = resolve_scripts(&["all".into()]).unwrap();
        assert_eq!(got.len(), SCRIPT_DEFS.len());
        assert!(resolve_scripts(&["nope".into()]).is_err());
        assert!(resolve_scripts(&["none".into()]).unwrap().is_empty());
    }

    #[test]
    fn title_extraction_handles_case() {
        assert_eq!(
            extract_title("<html><TITLE>  Hello World </TITLE></html>").as_deref(),
            Some("Hello World")
        );
        assert!(extract_title("<html>no title</html>").is_none());
    }

    #[tokio::test]
    async fn scripts_against_local_http_server() {
        use std::net::SocketAddr;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    let body = "<html><head><title>Test Sayfa</title></head><body>hi</body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nServer: nmapi-test/1.0\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(), body
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        let names: Vec<String> = vec!["http-title".into(), "http-headers".into()];
        let findings = run_scripts(addr.ip(), addr.port(), &names, 800).await;
        assert_eq!(findings.len(), 2);
        assert!(findings[0].output.contains("200 OK"), "{:?}", findings[0]);
        assert!(
            findings[0].output.contains("Test Sayfa"),
            "{:?}",
            findings[0]
        );
        assert!(
            findings[1].output.contains("nmapi-test"),
            "{:?}",
            findings[1]
        );
    }

    #[tokio::test]
    async fn banner_script_reads_server_greeting() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
            }
        });
        let findings = run_scripts(addr.ip(), addr.port(), &["banner".into()], 500).await;
        assert!(findings[0].output.contains("SSH-2.0"), "{:?}", findings[0]);
    }

    #[tokio::test]
    async fn script_error_is_reported_not_fatal() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let findings = run_scripts(addr.ip(), addr.port(), &["http-title".into()], 300).await;
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].output.starts_with("error:"),
            "{:?}",
            findings[0]
        );
    }
}
