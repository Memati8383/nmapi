//! Headless front end on the same scan engine as the GUI, safe to script.
//! Exit codes: 0 = scan finished, 1 = bad arguments, 2 = scan failed.
//! Example: nmapi-cli --targets 192.168.1.0/24 --ports top100 --udp -o -

use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use nmapi::export::ExportFormat;
use nmapi::scanner::run_scan;
use nmapi::types::{ScanConfig, ScanEvent, TOOL_NAME, TOOL_VERSION};

struct Args {
    targets: String,
    ports: String,
    timeout_ms: u64,
    concurrency: usize,
    tcp: bool,
    udp: bool,
    service_detection: bool,
    dns_lookup: bool,
    host_discovery: bool,
    scripts: Vec<String>,
    os_detection: bool,
    syn_scan: bool,
    format: ExportFormat,
    output: Option<String>,
    quiet: bool,
    json_status: bool,
}

fn usage() -> &'static str {
    "nmapi-cli — headless TCP/UDP port scanner\n\
\n\
USAGE:\n\
  nmapi-cli --targets <LIST> --ports <EXPR> [options]\n\
\n\
TARGET / PORTS:\n\
  -t, --targets <list>     IP, CIDR, range, hostname (comma/space separated)\n\
  -p, --ports <expr>       e.g. 22,80,443  1-1024  top100  top1000  T:80 U:53\n\
\n\
OPTIONS:\n\
      --tcp                TCP connect scan (default on)\n\
      --udp                UDP probe scan\n\
      --no-tcp             disable TCP\n\
      --timeout <ms>       connect timeout, 50..60000 (default 800)\n\
      --concurrency <n>    1..4096 in-flight probes (default 200)\n\
      --no-service         skip banner/service detection\n\
      --no-dns             skip reverse DNS\n\
      --host-discovery     pre-check hosts on common TCP ports\n\
      --script <list>      NSE-style scripts: all, or http-title,http-headers,\n\
                           http-robots,banner\n\
      --os                 TTL-based OS guess per host (uses system ping)\n\
      --syn                SYN (half-open) scan - needs Administrator\n\
  -f, --format <fmt>       text | json | csv | xml (default text)\n\
  -o, --output <file>      write report to file, or - for stdout\n\
  -q, --quiet              no progress lines on stderr\n\
      --version / --help\n"
}

fn parse_args() -> Result<Args, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut args = Args {
        targets: String::new(),
        ports: String::new(),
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
        format: ExportFormat::Text,
        output: None,
        quiet: false,
        json_status: false,
    };
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].as_str();
        // The closure borrows `i`, so every consuming arm advances the shared index
        // exactly once and the trailing `i += 1` still steps past the value.
        let mut next = |what: &str| -> Result<String, String> {
            i += 1;
            argv.get(i)
                .cloned()
                .ok_or_else(|| format!("{what} için değer eksik"))
        };
        match a {
            "-t" | "--targets" => args.targets = next("--targets")?,
            "-p" | "--ports" => args.ports = next("--ports")?,
            "--timeout" => {
                args.timeout_ms = next("--timeout")?
                    .parse()
                    .map_err(|_| "--timeout sayı olmalı".to_string())?
            }
            "--concurrency" => {
                args.concurrency = next("--concurrency")?
                    .parse()
                    .map_err(|_| "--concurrency sayı olmalı".to_string())?
            }
            "--tcp" => args.tcp = true,
            "--udp" => args.udp = true,
            "--no-tcp" => args.tcp = false,
            "--no-service" => args.service_detection = false,
            "--no-dns" => args.dns_lookup = false,
            "--host-discovery" => args.host_discovery = true,
            "--script" | "--scripts" => {
                let v = next("--script")?;
                let mut list = args.scripts;
                for part in v.split(',') {
                    list.push(part.trim().to_string());
                }
                args.scripts = list;
            }
            "--os" => args.os_detection = true,
            "--syn" => args.syn_scan = true,
            "-f" | "--format" => {
                let v = next("--format")?;
                args.format = match v.to_lowercase().as_str() {
                    "text" | "txt" => ExportFormat::Text,
                    "json" => ExportFormat::Json,
                    "csv" => ExportFormat::Csv,
                    "xml" => ExportFormat::Xml,
                    other => return Err(format!("bilinmeyen biçim: {other}")),
                };
            }
            "-o" | "--output" => args.output = Some(next("--output")?),
            "-q" | "--quiet" => args.quiet = true,
            // Machine-readable mode: stderr must carry the status line and nothing
            // else, so progress output is forced off.
            "--json-status" => {
                args.quiet = true;
                args.json_status = true;
            }
            // Both of these are successful asks, not errors: exit 0 immediately.
            "--version" | "-V" => {
                println!("{TOOL_NAME} {TOOL_VERSION}");
                std::process::exit(0);
            }
            "--help" | "-h" => {
                print!("{}", usage());
                std::process::exit(0);
            }
            other => return Err(format!("bilinmeyen argüman: {other}")),
        }
        i += 1;
    }
    if args.targets.trim().is_empty() {
        return Err("--targets zorunlu".into());
    }
    if args.ports.trim().is_empty() {
        return Err("--ports zorunlu".into());
    }
    Ok(args)
}

fn main() -> ExitCode {
    // Exit 1 is reserved for the command line itself; the usage text goes to stderr
    // so nothing ends up in a piped stdout.
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("hata: {e}\n\n{}", usage());
            return ExitCode::from(1);
        }
    };

    let config = ScanConfig {
        targets: args.targets.clone(),
        ports: args.ports.clone(),
        timeout_ms: args.timeout_ms,
        concurrency: args.concurrency,
        tcp: args.tcp,
        udp: args.udp,
        service_detection: args.service_detection,
        dns_lookup: args.dns_lookup,
        host_discovery: args.host_discovery,
        scripts: args.scripts.clone(),
        os_detection: args.os_detection,
        syn_scan: args.syn_scan,
    };
    // Caught before any socket opens: a bad target or port expression is still an
    // argument error, so it keeps exit 1.
    if let Err(e) = nmapi::scanner::validate(&config) {
        eprintln!("hata: {e}");
        return ExitCode::from(1);
    }

    // Past this point the failures are the scan's, not the caller's: exit 2.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("hata: runtime: {e}");
            return ExitCode::from(2);
        }
    };

    let (tx, rx) = std::sync::mpsc::channel::<ScanEvent>();
    let quiet = args.quiet;
    // Progress is printed from a drain thread so the scan never blocks on stderr.
    // `tx` is moved into run_scan, so the channel closes and this thread ends the
    // moment the scan returns — that is what makes the join below safe.
    let printer = std::thread::spawn(move || {
        let mut last_pct = u64::MAX;
        let mut warnings: Vec<String> = Vec::new();
        for ev in rx {
            match ev {
                ScanEvent::Phase { message, .. } if !quiet => eprintln!("[*] {message}"),
                ScanEvent::Warning(w) => {
                    if !quiet {
                        eprintln!("[!] {w}");
                    }
                    warnings.push(w);
                }
                ScanEvent::Progress { done, total } => {
                    if quiet || total == 0 {
                        continue;
                    }
                    let pct = done * 100 / total;
                    // 5% steps plus the final tick: a /24 with banners would otherwise
                    // bury stderr under one line per probe.
                    if pct != last_pct && (pct % 5 == 0 || done == total) {
                        last_pct = pct;
                        eprintln!(
                            "[{}] {done}/{total} ({pct}%)",
                            ".".repeat((pct / 5) as usize)
                        );
                    }
                }
                _ => {}
            }
        }
    });

    // No UI here: the progress callback is a no-op and the cancel flag is never set,
    // so Ctrl-C kills the process rather than unwinding a scan politely.
    let report = runtime.block_on(run_scan(
        config,
        tx,
        Arc::new(|| {}),
        Arc::new(AtomicBool::new(false)),
    ));
    // A panic in the printer must not swallow a report that already finished.
    let _ = printer.join();

    let report = match report {
        Ok(r) => r,
        Err(e) => {
            eprintln!("hata: {e}");
            return ExitCode::from(2);
        }
    };

    let rendered = match args.format.render(&report) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("hata: {e}");
            return ExitCode::from(2);
        }
    };

    match args.output.as_deref() {
        None | Some("-") => print!("{rendered}"),
        Some(path) => {
            if let Err(e) = std::fs::write(path, &rendered) {
                eprintln!("hata: {path}: {e}");
                return ExitCode::from(2);
            }
            if !args.quiet {
                eprintln!("[*] rapor yazıldı: {path}");
            }
        }
    }

    // Optional one-line machine status on stderr.
    if args.json_status {
        let open = report
            .results
            .iter()
            .filter(|r| r.state.is_open_like())
            .count();
        eprintln!(
            "{{\"open\":{open},\"hosts\":{},\"duration_ms\":{},\"cancelled\":{}}}",
            report.hosts.len(),
            report.duration_ms,
            report.cancelled
        );
    }

    ExitCode::SUCCESS
}
