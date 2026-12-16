//! GUI state and the scan event pump. The frame loop must call `handle_events`
//! every frame: the worker sends on a plain channel and nothing else drains it.
//! Only the event pump mutates results, hosts and warnings during a scan.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::Arc;
use std::time::Instant;

use eframe::egui;
use nmapi::export::ExportFormat;
use nmapi::history::{Diff, HistoryEntry};
use nmapi::scanner::Notifier;
use nmapi::settings::Settings;
use nmapi::types::{HostSummary, PortResult, ScanEvent, ScanReport, ServiceSource};

/// Port-range presets: (label, port spec). The empty spec in the last slot marks
/// the "custom" entry, which is also where an unrecognised saved spec falls back.
pub const PORT_PRESETS: [(&str, &str); 7] = [
    ("Hızlı · top100", "top100"),
    ("Geniş · top1000", "top1000"),
    ("Yaygın · 1-1024", "1-1024"),
    ("Tam · 1-65535", "1-65535"),
    ("Web", "80,443,8080,8443"),
    (
        "Veritabanı & uzak erişim",
        "1433,1521,3306,3389,5432,6379,27017",
    ),
    ("Özel", ""),
];

/// One-click timing profiles: (label, hint, timeout_ms, concurrency).
pub const SCAN_PROFILES: [(&str, &str, u64, usize); 3] = [
    ("Sessiz", "Yavaş, düşük iz — 1500 ms · 50 iş", 1500, 50),
    ("Dengeli", "Varsayılan — 800 ms · 200 iş", 800, 200),
    ("Agresif", "Hızlı, yüksek iz — 300 ms · 1000 iş", 300, 1000),
];

/// Quick-start cards: (title, subtitle, targets, ports). Title and subtitle are
/// display only; the two specs are copied straight into the settings.
pub const QUICK_STARTS: [(&str, &str, &str, &str); 4] = [
    (
        "Bu bilgisayar",
        "127.0.0.1 · ilk 1024 port",
        "127.0.0.1",
        "1-1024",
    ),
    (
        "Yerel ağ",
        "192.168.1.0/24 · top100",
        "192.168.1.0/24",
        "top100",
    ),
    (
        "Web sunucusu",
        "127.0.0.1 · 80, 443, 8080, 8443",
        "127.0.0.1",
        "80,443,8080,8443",
    ),
    (
        "Veritabanı & Uzak",
        "127.0.0.1 · 1433, 3306, 3389, 5432, 6379",
        "127.0.0.1",
        "1433,1521,3306,3389,5432,6379,27017",
    ),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Results,
    Hosts,
    Warnings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    HostPort,
    Port,
    State,
    Service,
}

/// Every menu entry, hotkey and palette action resolves to one of these, so the
/// same action cannot drift between the three entry points.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CommandId {
    StartOrStopScan,
    ClearResults,
    ResetSettings,
    ExportJson,
    ExportCsv,
    ExportText,
    ExportXml,
    ToggleTheme,
    ToggleLanguage,
    ToggleSidebar,
    ToggleShowClosed,
    FocusSearch,
    FocusTargets,
    OpenShortcuts,
    OpenAbout,
    OpenHistory,
    QuickLocalhost,
    QuickLocalNet,
    QuickWeb,
}

pub struct App {
    /// Owns the scan task; dropping the app aborts it with the runtime.
    pub runtime: tokio::runtime::Runtime,
    pub settings: Settings,
    /// Mirrors `settings.theme != "light"`; "system" resolves to dark here.
    pub dark: bool,
    /// Index into `PORT_PRESETS`, kept in sync with `settings.ports`.
    pub preset_index: usize,

    pub sidebar_open: bool,
    pub tab: Tab,
    pub search: String,
    pub focus_search_next: bool,
    pub focus_targets_next: bool,
    pub sort_key: SortKey,
    pub sort_asc: bool,

    pub running: bool,
    pub phase_text: String,
    pub progress_done: u64,
    pub progress_total: u64,
    pub scan_started: Option<Instant>,
    pub finished_ms: Option<u64>,
    pub error_banner: Option<String>,
    pub last_export: Option<String>,
    pub status_toast: Option<(String, Instant)>,

    pub results: Vec<PortResult>,
    /// Indices into `results` in display order, after search and sort. `results`
    /// itself is never reordered, so these indices stay valid until the next rebuild.
    pub filtered: Vec<usize>,
    pub hosts: Vec<HostSummary>,
    pub warnings: Vec<String>,
    /// Set only once a scan finishes or a history file is loaded.
    pub report: Option<ScanReport>,
    /// Index into `results`, not into `filtered`.
    pub selected_result: Option<usize>,

    /// Right end of the scan channel; `None` while idle.
    pub rx: Option<Receiver<ScanEvent>>,
    /// Cancellation flag shared with the worker; `None` while idle.
    pub cancel: Option<Arc<AtomicBool>>,

    pub palette_open: bool,
    pub palette_query: String,
    pub palette_selected: usize,
    pub palette_focus_next: bool,
    pub shortcuts_open: bool,
    pub about_open: bool,
    pub history_open: bool,
    pub history: Vec<HistoryEntry>,
    pub diff_open: bool,
    /// Result of the last comparison against a history file; `None` until one runs.
    pub diff: Option<Diff>,
}

impl App {
    pub fn new(_cc: &eframe::CreationContext<'_>, mut settings: Settings) -> Self {
        settings.clamp();
        let dark = settings.theme != "light";

        // An empty spec is the custom slot and never matches; anything unrecognised
        // (hand-edited settings, an old build) lands on the custom entry too.
        let preset_index = PORT_PRESETS
            .iter()
            .position(|p| !p.1.is_empty() && p.1 == settings.ports)
            .unwrap_or(PORT_PRESETS.len() - 1);

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        Self {
            runtime,
            settings,
            dark,
            preset_index,
            sidebar_open: true,
            tab: Tab::Results,
            search: String::new(),
            focus_search_next: false,
            focus_targets_next: false,
            sort_key: SortKey::HostPort,
            sort_asc: true,
            running: false,
            phase_text: String::new(),
            progress_done: 0,
            progress_total: 0,
            scan_started: None,
            finished_ms: None,
            error_banner: None,
            last_export: None,
            status_toast: None,
            results: Vec::new(),
            filtered: Vec::new(),
            hosts: Vec::new(),
            warnings: Vec::new(),
            report: None,
            selected_result: None,
            rx: None,
            cancel: None,
            palette_open: false,
            palette_query: String::new(),
            palette_selected: 0,
            palette_focus_next: false,
            shortcuts_open: false,
            about_open: false,
            history_open: false,
            history: nmapi::history::list_reports(),
            diff_open: false,
            diff: None,
        }
    }

    pub fn set_language(&mut self, code: &str) {
        self.settings.language = code.to_string();
        // The global i18n table and the persisted setting must move together; the next
        // frame renders from the table, the next launch from the file.
        crate::i18n::set_language(code);
        self.persist();
    }

    pub fn set_dark(&mut self, ctx: &egui::Context, dark: bool) {
        self.dark = dark;
        self.settings.theme = if dark { "dark" } else { "light" }.into();
        // beau keeps its own global preference; pushing it here stops the skin from
        // disagreeing with the flag until the next restart.
        beau::set_preference(
            ctx,
            if dark {
                egui::ThemePreference::Dark
            } else {
                egui::ThemePreference::Light
            },
        );
        self.persist();
    }

    /// Clamp first: the UI writes straight into `settings`, so unvalidated values
    /// would otherwise reach the file.
    pub fn persist(&mut self) {
        self.settings.clamp();
        let _ = nmapi::settings::save(&self.settings);
    }

    pub fn toast(&mut self, msg: impl Into<String>) {
        self.status_toast = Some((msg.into(), Instant::now()));
    }

    pub fn start_scan(&mut self, ctx: &egui::Context) {
        if self.running {
            return;
        }
        // Validate before touching anything: a rejected config must leave the
        // previous results on screen instead of clearing them.
        let config = self.settings.to_scan_config();
        if let Err(err) = nmapi::scanner::validate(&config) {
            self.error_banner = Some(err);
            return;
        }

        self.persist();
        self.error_banner = None;
        self.last_export = None;
        self.results.clear();
        self.filtered.clear();
        self.hosts.clear();
        self.warnings.clear();
        self.report = None;
        self.selected_result = None;
        self.progress_done = 0;
        self.progress_total = 0;
        self.finished_ms = None;
        self.phase_text = crate::i18n::tr("Başlatılıyor…").to_string();
        self.running = true;
        self.scan_started = Some(Instant::now());

        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_clone = cancel.clone();
        let ctx_clone = ctx.clone();
        let notify: Notifier = Arc::new(move || ctx_clone.request_repaint());

        self.rx = Some(rx);
        self.cancel = Some(cancel);

        // Failures arrive on the channel as `ScanEvent::Failed`; the join handle is
        // dropped on purpose, the receiver is the only completion signal we watch.
        self.runtime.spawn(async move {
            let _ = nmapi::scanner::run_scan(config, tx, notify, cancel_clone).await;
        });
    }

    pub fn stop_scan(&mut self) {
        if let Some(cancel) = &self.cancel {
            // Relaxed is enough: the flag is a one-way hint polled by the scan loop,
            // nothing is published through it and the ordering does not matter.
            cancel.store(true, Ordering::Relaxed);
            self.phase_text = crate::i18n::tr("Durduruluyor…").to_string();
        }
    }

    pub fn handle_events(&mut self) {
        // Drain first, apply second: `apply_event` takes `&mut self`, and the receiver
        // lives in a field of `self`.
        let mut disconnected = false;
        let mut drained = Vec::new();
        if let Some(rx) = &self.rx {
            loop {
                match rx.try_recv() {
                    Ok(ev) => drained.push(ev),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        // Rebuild the filter once per frame, not once per event: a burst of Open
        // events would otherwise re-sort the whole result list for every port.
        let mut new_rows = false;
        for ev in drained {
            new_rows |= matches!(ev, ScanEvent::Open { .. });
            self.apply_event(ev);
        }
        if new_rows {
            self.rebuild_filter();
        }
        if disconnected {
            self.running = false;
            self.rx = None;
            self.cancel = None;
        }
    }

    fn apply_event(&mut self, event: ScanEvent) {
        match event {
            ScanEvent::Phase { message, .. } => {
                self.phase_text = localize_phase(&message);
            }
            ScanEvent::Host {
                host,
                hostname,
                status,
            } => {
                if let Some(existing) = self.hosts.iter_mut().find(|h| h.host == host) {
                    existing.status = status;
                    // A later host event without a name must not erase a resolved one.
                    if hostname.is_some() {
                        existing.hostname = hostname;
                    }
                } else {
                    self.hosts.push(HostSummary {
                        host,
                        hostname,
                        status,
                        os_guess: None,
                        open_ports: 0,
                        probed_ports: 0,
                    });
                }
            }
            ScanEvent::Open { result } => {
                // The counter tracks open-like results only, so a filtered port does not
                // inflate the open count on the host row. Filtering waits for handle_events.
                if let Some(h) = self.hosts.iter_mut().find(|h| h.host == result.host) {
                    if result.state.is_open_like() {
                        h.open_ports += 1;
                    }
                }
                self.results.push(result);
            }
            ScanEvent::Progress { done, total } => {
                self.progress_done = done;
                self.progress_total = total;
            }
            ScanEvent::Warning(w) => {
                self.warnings.push(w);
            }
            ScanEvent::Finished { report } => {
                // A failed history write is not worth interrupting the user for; the
                // report stays in memory and can still be exported by hand.
                let _ = nmapi::history::save_report(&report);
                self.running = false;
                self.rx = None;
                self.cancel = None;
                self.finished_ms = Some(report.duration_ms);
                self.phase_text = crate::i18n::tr(if report.cancelled {
                    "İptal edildi"
                } else {
                    "Tamamlandı"
                })
                .to_string();
                // The final report replaces the live vector, so an index would point at
                // a different row. Re-resolve the selection by host, port and protocol.
                let selected = self
                    .selected_result
                    .and_then(|i| self.results.get(i))
                    .map(|r| (r.host, r.port, r.protocol));
                self.results = report.results.clone();
                self.selected_result = selected.and_then(|key| {
                    self.results
                        .iter()
                        .position(|r| (r.host, r.port, r.protocol) == key)
                });
                self.hosts = report.hosts.clone();
                self.warnings = report.warnings.clone();
                self.report = Some(report);
                self.rebuild_filter();
            }
            ScanEvent::Failed { message } => {
                self.running = false;
                self.rx = None;
                self.cancel = None;
                self.phase_text = crate::i18n::tr("Hata").to_string();
                self.error_banner = Some(message);
            }
        }
    }

    /// Replace the workspace contents with a report loaded from history. Also drops
    /// any search text and returns to the results tab, so the loaded rows are visible.
    pub fn load_history(&mut self, path: &std::path::Path) {
        match nmapi::history::load_report(path) {
            Ok(report) => {
                self.running = false;
                self.rx = None;
                self.cancel = None;
                self.finished_ms = Some(report.duration_ms);
                self.phase_text = crate::i18n::tr(if report.cancelled {
                    "İptal edildi (geçmiş)"
                } else {
                    "Geçmiş tarama"
                })
                .to_string();
                self.results = report.results.clone();
                self.hosts = report.hosts.clone();
                self.warnings = report.warnings.clone();
                self.report = Some(report);
                self.selected_result = None;
                self.tab = Tab::Results;
                self.search.clear();
                self.rebuild_filter();
                self.history_open = false;
                self.toast(crate::i18n::tr("Geçmiş tarama yüklendi"));
            }
            Err(e) => self.error_banner = Some(format!("Geçmiş okunamadı: {e}")),
        }
    }

    /// Compare the current report (new) against a history file (base). Arg: the
    /// history file to diff against. Requires a finished scan, since both sides are
    /// needed and the current one only exists after `Finished` or `load_history`.
    pub fn compare_history(&mut self, path: &std::path::Path) {
        let Some(current) = self.report.as_ref() else {
            self.error_banner = Some(
                crate::i18n::tr("Karşılaştırma için önce bir tarama yapın.").into(),
            );
            return;
        };
        match nmapi::history::load_report(path) {
            Ok(base) => {
                self.diff = Some(nmapi::history::diff_reports(&base, current));
                self.diff_open = true;
                self.history_open = false;
            }
            Err(e) => self.error_banner = Some(format!("Geçmiş okunamadı: {e}")),
        }
    }

    /// Recompute `filtered` from the search box, the closed-port toggle and the sort
    /// key. The search runs over every visible column; matching is case-folded once
    /// per row, so an empty query short-circuits before any string work.
    pub fn rebuild_filter(&mut self) {
        let q = self.search.trim().to_lowercase();
        let show_closed = self.settings.show_closed;
        let mut indices: Vec<usize> = self
            .results
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                if !show_closed && !r.state.is_open_like() {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                r.host.to_string().contains(&q)
                    || r.hostname
                        .as_deref()
                        .is_some_and(|h| h.to_lowercase().contains(&q))
                    || r.port.to_string().contains(&q)
                    || r.protocol.as_str().contains(&q)
                    || r.state.as_str().contains(&q)
                    || r.service_label().to_lowercase().contains(&q)
                    || r.banner
                        .as_deref()
                        .is_some_and(|b| b.to_lowercase().contains(&q))
            })
            .map(|(i, _)| i)
            .collect();

        // Sorting is applied to the index list, never to `results`; the tie-breakers
        // keep the order stable across rebuilds so rows do not jump while scanning.
        let results = &self.results;
        let key = self.sort_key;
        let asc = self.sort_asc;
        indices.sort_by(|&a, &b| {
            let ra = &results[a];
            let rb = &results[b];
            let ord = match key {
                SortKey::HostPort => ra
                    .host
                    .cmp(&rb.host)
                    .then(ra.port.cmp(&rb.port))
                    .then(ra.protocol.as_str().cmp(rb.protocol.as_str())),
                SortKey::Port => ra.port.cmp(&rb.port).then(ra.host.cmp(&rb.host)),
                SortKey::State => ra
                    .state
                    .as_str()
                    .cmp(rb.state.as_str())
                    .then(ra.port.cmp(&rb.port)),
                SortKey::Service => ra
                    .service_label()
                    .to_lowercase()
                    .cmp(&rb.service_label().to_lowercase())
                    .then(ra.port.cmp(&rb.port)),
            };
            if asc {
                ord
            } else {
                ord.reverse()
            }
        });
        self.filtered = indices;
    }

    /// Wipes the workspace. Refuses while a scan is running: events still in flight
    /// would repopulate some lists and not others.
    pub fn clear_results(&mut self) {
        if self.running {
            return;
        }
        self.results.clear();
        self.filtered.clear();
        self.hosts.clear();
        self.warnings.clear();
        self.report = None;
        self.selected_result = None;
        self.finished_ms = None;
        self.last_export = None;
        self.error_banner = None;
        self.phase_text.clear();
        self.progress_done = 0;
        self.progress_total = 0;
    }

    /// Resets the scan parameters only. Theme, language, window size and the
    /// show-closed toggle are UI state and survive the reset.
    pub fn reset_scan_settings(&mut self) {
        let theme = self.settings.theme.clone();
        let show_closed = self.settings.show_closed;
        let window_size = self.settings.window_size;
        let language = self.settings.language.clone();
        self.settings = Settings {
            theme,
            show_closed,
            window_size,
            language,
            ..Settings::default()
        };
        self.preset_index = PORT_PRESETS
            .iter()
            .position(|p| !p.1.is_empty() && p.1 == self.settings.ports)
            .unwrap_or(PORT_PRESETS.len() - 1);
        self.persist();
        self.toast(crate::i18n::tr("Tarama ayarları varsayılana sıfırlandı"));
    }

    pub fn export(&mut self, fmt: ExportFormat) {
        let Some(report) = &self.report else {
            self.error_banner = Some(
                crate::i18n::tr("Dışa aktarmak için tamamlanmış bir tarama gerekli.").into(),
            );
            return;
        };
        let default_name = format!("nmapi-rapor.{}", fmt.extension());
        let (filter_label, _) = fmt.file_filter();
        let Some(path) =
            nmapi::file_dialog::save_file(&default_name, filter_label, fmt.extension())
        else {
            return;
        };
        let rendered = match fmt.render(report) {
            Ok(s) => s,
            Err(e) => {
                self.error_banner = Some(format!("Dışa aktarma hatası: {e}"));
                return;
            }
        };
        match std::fs::write(&path, rendered) {
            Ok(()) => {
                self.last_export = Some(path.display().to_string());
                self.toast(format!("Rapor dışa aktarıldı: {}", path.display()));
            }
            Err(e) => {
                self.error_banner = Some(format!("Dışa aktarma hatası: {e}"));
            }
        }
    }

    /// Single dispatch point for menu entries, hotkeys and the command palette.
    /// Needs a context because theme changes and quick starts repaint immediately.
    pub fn execute_command(&mut self, ctx: &egui::Context, cmd: CommandId) {
        match cmd {
            CommandId::StartOrStopScan => {
                if self.running {
                    self.stop_scan();
                } else {
                    self.start_scan(ctx);
                }
            }
            CommandId::ClearResults => self.clear_results(),
            CommandId::ResetSettings => self.reset_scan_settings(),
            CommandId::ExportJson => self.export(ExportFormat::Json),
            CommandId::ExportCsv => self.export(ExportFormat::Csv),
            CommandId::ExportText => self.export(ExportFormat::Text),
            CommandId::ExportXml => self.export(ExportFormat::Xml),
            CommandId::ToggleTheme => self.set_dark(ctx, !self.dark),
            CommandId::ToggleLanguage => {
                let next = if self.settings.language == "en" {
                    "tr"
                } else {
                    "en"
                };
                self.set_language(next);
            }
            CommandId::ToggleSidebar => self.sidebar_open = !self.sidebar_open,
            CommandId::ToggleShowClosed => {
                self.settings.show_closed = !self.settings.show_closed;
                self.rebuild_filter();
                self.persist();
            }
            CommandId::FocusSearch => {
                self.tab = Tab::Results;
                self.focus_search_next = true;
            }
            CommandId::FocusTargets => {
                self.sidebar_open = true;
                self.focus_targets_next = true;
            }
            CommandId::OpenShortcuts => self.shortcuts_open = true,
            CommandId::OpenAbout => self.about_open = true,
            CommandId::OpenHistory => {
                self.history = nmapi::history::list_reports();
                self.history_open = true;
            }
            CommandId::QuickLocalhost => {
                self.settings.targets = "127.0.0.1".into();
                self.settings.ports = "1-1024".into();
                self.preset_index = 1;
                self.start_scan(ctx);
            }
            CommandId::QuickLocalNet => {
                self.settings.targets = "192.168.1.0/24".into();
                self.settings.ports = "top100".into();
                self.preset_index = 0;
                self.start_scan(ctx);
            }
            CommandId::QuickWeb => {
                self.settings.targets = "127.0.0.1".into();
                self.settings.ports = "80,443,8080,8443".into();
                self.preset_index = 3;
                self.start_scan(ctx);
            }
        }
    }
}

/// Translate a scan-phase message. The engine emits Turkish text with dynamic
/// numbers baked in, so messages that carry a count are matched on their fixed
/// prefix; everything else is looked up in the `tr` table as a whole string.
fn localize_phase(msg: &str) -> String {
    if crate::i18n::language() == crate::i18n::Lang::En {
        if let Some(rest) = msg.strip_prefix("Taranıyor: ") {
            return format!("Scanning: {rest}");
        }
    }
    crate::i18n::tr(msg).to_string()
}

/// How the service name was obtained, for the inspector. Same as `fmt_duration_ms`,
/// these labels bypass `i18n` on purpose.
pub fn source_label(source: &ServiceSource) -> &'static str {
    match source {
        ServiceSource::PortTable => "Port Tablosu",
        ServiceSource::Banner => "Banner",
        ServiceSource::Tls => "TLS El Sıkışması",
    }
}

/// Duration for the KPI cards. The unit suffixes are Turkish literals, not i18n keys,
/// so they read the same in both languages.
pub fn fmt_duration_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else if ms < 60_000 {
        format!("{:.2} sn", ms as f64 / 1000.0)
    } else {
        let secs = ms / 1000;
        format!("{} dk {} sn", secs / 60, secs % 60)
    }
}
