//! Right-hand detail panel for the selected port result: state, service, scripts and banner.
//! Constraint: the panel is omitted entirely when nothing is selected, so the workspace keeps the
//! full width instead of losing a column to an empty pane.

use eframe::egui::{self, Align, Layout, Margin, Panel, RichText, ScrollArea};
use nmapi::types::PortState;

use crate::app_state::{source_label, App};
use crate::i18n::tr;
use crate::theme::TD;
use crate::ui_kit as kit;

pub fn draw_inspector(app: &mut App, ui: &mut egui::Ui) {
    let Some(idx) = app.selected_result else {
        return;
    };
    // Cloned rather than borrowed: the close button below mutates `app`, and results can be cleared
    // under a stale selection index, which is what the `None` arm resets.
    let Some(result) = app.results.get(idx).cloned() else {
        app.selected_result = None;
        return;
    };
    let ctx = ui.ctx().clone();
    let p = kit::pal(ui);

    // Bounds come from tokens so a drag cannot squeeze the panel below its content width.
    Panel::right("port_inspector")
        .resizable(true)
        .default_size(TD.inspector_width)
        .min_size(TD.inspector_min_width)
        .max_size(TD.inspector_max_width)
        .frame(
            eframe::egui::Frame::new()
                .fill(p.panel)
                .inner_margin(Margin::same(TD.space_5 as i8)),
        )
        .show(ui, |ui| {
            let p = kit::pal(ui);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} / {}",
                        result.port,
                        result.protocol.as_str().to_uppercase()
                    ))
                    .size(TD.font_title)
                    .strong()
                    .color(p.text),
                );
                ui.add_space(TD.space_2);
                // Open-filtered gets the accent rather than a warning colour: the port did answer,
                // it is just not reliably reachable.
                let color = match result.state {
                    PortState::Open => p.success,
                    PortState::OpenFiltered => p.accent,
                    PortState::Filtered => p.warning,
                    _ => p.text_muted,
                };
                kit::badge(ui, result.state.as_str(), color);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if kit::ghost(ui, "×").on_hover_text(tr("Kapat")).clicked() {
                        app.selected_result = None;
                    }
                });
            });

            kit::gap(ui, TD.space_4);
            kit::divider(ui);
            kit::gap(ui, TD.space_4);

            // No id salt: exactly one inspector is ever on screen, so the default id cannot clash.
            ScrollArea::vertical().show(ui, |ui| {
                kv(ui, "Host", &result.host.to_string());
                if let Some(hn) = &result.hostname {
                    kv(ui, tr("Alan Adı"), hn);
                }
                kv(ui, "Neden", &result.reason);
                if let Some(ms) = result.latency_ms {
                    kv(ui, tr("Gecikme"), &format!("{ms} ms"));
                }

                if let Some(svc) = &result.service {
                    kit::gap(ui, TD.space_5);
                    kit::section_label(ui, tr("SERVİS BİLGİSİ"));
                    kit::gap(ui, TD.space_2);
                    kit::card(ui, |ui| {
                        if let Some(name) = &svc.name {
                            kv(ui, tr("Servis"), name);
                        }
                        if let Some(prod) = &svc.product {
                            kv(ui, tr("Ürün"), prod);
                        }
                        if let Some(ver) = &svc.version {
                            kv(ui, tr("Sürüm"), ver);
                        }
                        if let Some(extra) = &svc.extrainfo {
                            kv(ui, "Ek Bilgi", extra);
                        }
                        if let Some(tun) = &svc.tunnel {
                            kv(ui, tr("Tünel"), tun);
                        }
                        kv(ui, "Kaynak", source_label(&svc.source));
                    });
                }

                if !result.scripts.is_empty() {
                    kit::gap(ui, TD.space_5);
                    kit::section_label(ui, tr("BETİKLER"));
                    kit::gap(ui, TD.space_2);
                    kit::card(ui, |ui| {
                        for f in &result.scripts {
                            ui.label(
                                RichText::new(f.script.as_str())
                                    .size(TD.font_caption)
                                    .strong()
                                    .color(p.accent),
                            );
                            ui.label(
                                RichText::new(&f.output)
                                    .monospace()
                                    .size(TD.font_caption)
                                    .color(p.text),
                            );
                            kit::gap(ui, TD.space_2);
                        }
                    });
                }

                if let Some(banner) = &result.banner {
                    kit::gap(ui, TD.space_5);
                    // Copy button sits on the same row as the section label, hence the nested
                    // right-to-left layout rather than a separate row.
                    ui.horizontal(|ui| {
                        kit::section_label(ui, "BANNER");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if kit::ghost(ui, tr("Kopyala")).clicked() {
                                ctx.copy_text(banner.clone());
                            }
                        });
                    });
                    kit::gap(ui, TD.space_2);
                    kit::card(ui, |ui| {
                        ui.label(
                            RichText::new(banner)
                                .monospace()
                                .size(TD.font_caption)
                                .color(p.text),
                        );
                    });
                }
            });
        });
}

/// Key on the left, value flush right. The value goes through a nested right-to-left layout, so
/// it is added first in reading order even though it paints last.
fn kv(ui: &mut egui::Ui, key: &str, value: &str) {
    let p = kit::pal(ui);
    ui.horizontal(|ui| {
        ui.label(RichText::new(key).size(TD.font_caption).color(p.text_muted));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(value).size(TD.font_caption).color(p.text));
        });
    });
    kit::gap(ui, TD.space_1);
}
