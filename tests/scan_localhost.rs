use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use nmapi::scanner::{run_scan, Notifier};
use nmapi::types::{PortState, ScanConfig, ScanEvent};

#[test]
fn scans_a_local_listener_and_reports_it_open() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });

        let config = ScanConfig {
            targets: "127.0.0.1".into(),
            ports: port.to_string(),
            timeout_ms: 500,
            concurrency: 8,
            tcp: true,
            udp: false,
            service_detection: false,
            dns_lookup: false,
            host_discovery: false,
            scripts: Vec::new(),
            os_detection: false,
            syn_scan: false,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let notify: Notifier = Arc::new(|| {});
        let report = run_scan(config, tx, notify, Arc::new(AtomicBool::new(false)))
            .await
            .unwrap();

        let result = report
            .results
            .iter()
            .find(|r| {
                r.host == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) && r.port == port
            })
            .expect("localhost port missing from the report");
        assert_eq!(result.state, PortState::Open);
        assert!(!report.cancelled);

        let mut saw_finished = false;
        while let Ok(event) = rx.try_recv() {
            if matches!(event, ScanEvent::Finished { .. }) {
                saw_finished = true;
            }
        }
        assert!(saw_finished, "the final Finished event was not emitted");
    });
}
