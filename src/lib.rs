//! nmapi core library: targeting, port expressions, probes, orchestration,
//! service fingerprints and report export. The egui binary lives in `main.rs`;
//! `npcap` is Windows-only because the raw-socket SYN path needs the Npcap SDK.

pub mod export;
pub mod file_dialog;
pub mod history;
pub mod input;
#[cfg(windows)]
pub mod npcap;
pub mod os_fingerprint;
pub mod ports;
pub mod probe;
pub mod reverse;
pub mod scanner;
pub mod scripts;
pub mod services;
pub mod settings;
pub mod synscan;
pub mod types;
