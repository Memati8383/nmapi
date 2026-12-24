use std::sync::{atomic::AtomicBool, mpsc, Arc};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};

use nmapi::export::ExportFormat;
use nmapi::scanner::run_scan;
use nmapi::types::{PortState, Protocol, ScanConfig, ScanEvent};

#[tokio::test]
async fn real_e2e_scan_and_export() {
    // 1. Start a real local TCP listener that sends an SSH banner
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let tcp_task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let _ = socket.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
                let _ = socket.shutdown().await;
            });
        }
    });

    // 2. Start a real local UDP socket that replies to probes
    let udp_socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let udp_port = udp_socket.local_addr().unwrap().port();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((len, peer)) = udp_socket.recv_from(&mut buf).await {
            let _ = udp_socket.send_to(&buf[..len], peer).await;
        }
    });

    // 3. Configure a real scan covering TCP, UDP, banner/service detection, and reverse DNS
    let config = ScanConfig {
        targets: "127.0.0.1".to_string(),
        ports: format!("{tcp_port},{udp_port}"),
        tcp: true,
        udp: true,
        service_detection: true,
        dns_lookup: true,
        timeout_ms: 1000,
        concurrency: 16,
        ..Default::default()
    };

    let (tx, rx) = mpsc::channel::<ScanEvent>();
    let notify: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
    let cancel = Arc::new(AtomicBool::new(false));

    let report = tokio::time::timeout(
        Duration::from_secs(15),
        run_scan(config, tx, notify, cancel),
    )
    .await
    .expect("scan timed out")
    .expect("scan failed");

    // 4. Verify progress events were emitted
    let events: Vec<ScanEvent> = rx.try_iter().collect();
    assert!(!events.is_empty(), "expected scan events");

    // 5. Verify host and port results
    assert_eq!(report.hosts.len(), 1);
    let host = &report.hosts[0];
    assert_eq!(host.host.to_string(), "127.0.0.1");

    let tcp_res = report
        .results
        .iter()
        .find(|p| p.port == tcp_port && p.protocol == Protocol::Tcp)
        .expect("missing tcp port result");
    assert_eq!(tcp_res.state, PortState::Open);
    assert!(
        tcp_res
            .banner
            .as_deref()
            .unwrap_or("")
            .contains("SSH-2.0-OpenSSH_9.6"),
        "expected SSH banner, got: {:?}",
        tcp_res.banner
    );

    let udp_res = report
        .results
        .iter()
        .find(|p| p.port == udp_port && p.protocol == Protocol::Udp)
        .expect("missing udp port result");
    assert_eq!(udp_res.state, PortState::Open);

    // 6. Verify all export formats (Text, Csv, Json, Xml)
    for fmt in [
        ExportFormat::Text,
        ExportFormat::Csv,
        ExportFormat::Json,
        ExportFormat::Xml,
    ] {
        let rendered = fmt.render(&report).expect("export render failed");
        assert!(
            rendered.contains("127.0.0.1"),
            "export {:?} missing host IP",
            fmt
        );
        assert!(
            rendered.contains(&tcp_port.to_string()),
            "export {:?} missing tcp port",
            fmt
        );
    }

    tcp_task.abort();
    udp_task.abort();
}
