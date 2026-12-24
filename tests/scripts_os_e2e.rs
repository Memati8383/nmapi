use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use nmapi::scanner::run_scan;
use nmapi::types::{ScanConfig, ScanEvent};

/// End-to-end: an open port gets NSE-style script findings in the report, and
/// OS detection leaves a label (or None when ICMP is unavailable).
#[tokio::test]
async fn scripts_and_os_detection_end_to_end() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let body = "<html><title>E2E Title</title></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nServer: e2e-server/1.0\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    let config = ScanConfig {
        targets: "127.0.0.1".into(),
        ports: port.to_string(),
        timeout_ms: 800,
        concurrency: 8,
        tcp: true,
        udp: false,
        service_detection: true,
        dns_lookup: false,
        host_discovery: false,
        scripts: vec!["all".into()],
        os_detection: true,
        syn_scan: false,
    };

    let (tx, _rx) = std::sync::mpsc::channel::<ScanEvent>();
    let report = tokio::time::timeout(
        Duration::from_secs(15),
        run_scan(
            config,
            tx,
            Arc::new(|| {}),
            Arc::new(AtomicBool::new(false)),
        ),
    )
    .await
    .expect("scan timed out")
    .expect("scan failed");

    let result = report
        .results
        .iter()
        .find(|r| r.port == port)
        .expect("missing result");
    assert_eq!(result.state.as_str(), "open");
    assert!(
        result
            .scripts
            .iter()
            .any(|f| f.script == "http-title" && f.output.contains("E2E Title")),
        "expected http-title finding, got {:?}",
        result.scripts
    );
    assert!(
        result
            .scripts
            .iter()
            .any(|f| f.script == "http-headers" && f.output.contains("e2e-server")),
        "expected http-headers finding, got {:?}",
        result.scripts
    );

    // OS guess is optional (ICMP can be blocked in sandboxes), but when present
    // it must be a proper label.
    if let Some(os) = &report.hosts[0].os_guess {
        assert!(os.contains("TTL"), "unexpected os_guess: {os}");
    }
}
