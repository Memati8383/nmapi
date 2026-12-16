//! Scan-history browser and report-diff modals, both built on the shared `kit::modal`.
//! Constraint: the modal body only records the chosen path; loading and comparing happen after the
//! closure returns, because they need `&mut App` while the modal still borrows it.

use eframe::egui::{self, Align, Layout, RichText, ScrollArea};

use crate::app_state::{fmt_duration_ms, App};
use crate::i18n::tr;
use crate::theme::TD;
use crate::ui_kit as kit;

pub fn draw_history(app: &mut App, ctx: &egui::Context) {
    if !app.history_open {
        return;
    }
    // The flag is copied in and written back afterwards: `kit::modal` takes `&mut bool` so its own
    // close button can flip it.
    let mut open = app.history_open;
    let mut load: Option<std::path::PathBuf> = None;
    let mut compare: Option<std::path::PathBuf> = None;
    let has_current = app.report.is_some();
    let history = app.history.clone();

    kit::modal(
        ctx,
        "history_modal",
        tr("Tarama Geçmişi"),
        &mut open,
        TD.modal_width,
        |ui| {
            let p = kit::pal(ui);
            if history.is_empty() {
                kit::muted(
                    ui,
                    tr("Henüz kayıtlı tarama yok. Tamamlanan her tarama burada saklanır."),
                );
                return;
            }
            kit::muted(ui, tr("Son 30 tarama. Yükle: sonuçları incele. Karşılaştır: mevcut raporla farkı gör."));
            kit::gap(ui, TD.space_3);
            ScrollArea::vertical()
                .max_height(TD.history_max_height)
                .show(ui, |ui| {
                    for (idx, entry) in history.iter().enumerate() {
                        // Alternating fill keeps long entries readable without divider widgets.
                        let bg = if idx % 2 == 1 { p.surface } else { p.panel };
                        eframe::egui::Frame::new()
                            .fill(bg)
                            .corner_radius(TD.radius_sm)
                            .inner_margin(eframe::egui::Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{}  ·  {} {} / {} host",
                                                fmt_time(entry.started_unix),
                                                entry.open_ports,
                                                tr("açık port"),
                                                entry.host_count
                                            ))
                                            .size(TD.font_body)
                                            .strong()
                                            .color(p.text),
                                        );
                                        ui.label(
                                            RichText::new(format!(
                                                "{}  →  {}  ·  {}",
                                                entry.targets,
                                                entry.ports,
                                                fmt_duration_ms(entry.duration_ms)
                                            ))
                                            .size(TD.font_caption)
                                            .color(p.text_faint),
                                        );
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        // Compare needs a current report to diff against, so it is
                                        // disabled rather than hidden to keep the row layout stable.
                                        if ui
                                            .add_enabled(
                                                has_current,
                                                eframe::egui::Button::new(tr("Karşılaştır")),
                                            )
                                            .clicked()
                                        {
                                            compare = Some(entry.path.clone());
                                        }
                                        if kit::primary(ui, tr("Yükle")).clicked() {
                                            load = Some(entry.path.clone());
                                        }
                                    });
                                });
                            });
                        kit::gap(ui, TD.space_2);
                    }
                });
        },
    );

    app.history_open = open;
    if let Some(path) = load {
        app.load_history(&path);
    }
    if let Some(path) = compare {
        app.compare_history(&path);
    }
}

pub fn draw_diff(app: &mut App, ctx: &egui::Context) {
    if !app.diff_open {
        return;
    }
    // A closed modal with no diff payload is a stale flag: reset it so the next diff opens cleanly.
    let Some(diff) = app.diff.clone() else {
        app.diff_open = false;
        return;
    };
    let mut open = app.diff_open;
    kit::modal(
        ctx,
        "diff_modal",
        tr("Rapor Karşılaştırması"),
        &mut open,
        TD.modal_width,
        |ui| {
            let p = kit::pal(ui);
            if diff.is_empty() {
                kit::muted(ui, tr("İki tarama arasında açık port farkı yok."));
                return;
            }
            ScrollArea::vertical()
                .max_height(TD.diff_max_height)
                .show(ui, |ui| {
                    section(ui, tr("YENİ AÇILAN"), &diff.added, p.success);
                    section(ui, tr("KAPANAN"), &diff.removed, p.danger);
                    if !diff.changed.is_empty() {
                        kit::gap(ui, TD.space_4);
                        kit::section_label(ui, &format!("{} ({})", tr("DEĞİŞEN"), diff.changed.len()));
                        kit::gap(ui, TD.space_2);
                        for (old, new) in &diff.changed {
                            ui.label(
                                RichText::new(format!(
                                    "{}/{}  ·  {} {}  →  {} {}",
                                    old.host,
                                    old.port,
                                    old.state.as_str(),
                                    old.service_label(),
                                    new.state.as_str(),
                                    new.service_label()
                                ))
                                .monospace()
                                .size(TD.font_caption)
                                .color(p.text_muted),
                            );
                        }
                    }
                });
        },
    );
    app.diff_open = open;
}

/// One diff group (added or removed). An empty group renders nothing, not an empty header.
fn section(
    ui: &mut egui::Ui,
    title: &str,
    rows: &[nmapi::types::PortResult],
    color: eframe::egui::Color32,
) {
    if rows.is_empty() {
        return;
    }
    let p = kit::pal(ui);
    kit::gap(ui, TD.space_4);
    kit::section_label(ui, &format!("{title} ({})", rows.len()));
    kit::gap(ui, TD.space_2);
    for r in rows {
        ui.horizontal(|ui| {
            ui.label(RichText::new("●").size(TD.font_caption).color(color));
            ui.label(
                RichText::new(format!(
                    "{}/{}  ·  {}  ·  {}",
                    r.host,
                    r.port,
                    r.protocol.as_str(),
                    r.service_label()
                ))
                .monospace()
                .size(TD.font_caption)
                .color(p.text),
            );
        });
    }
}

/// Histories store UTC; formatting is delegated so sidebar, table and export agree on the format.
pub fn fmt_time(unix: u64) -> String {
    nmapi::export::format_unix_utc(unix)
}
