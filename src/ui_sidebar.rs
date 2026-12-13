//! Left scan-settings panel: targets, ports, protocol, detection flags, scripts, performance.
//! Constraint: every control is wrapped in one `add_enabled_ui` gate on `app.running`, so the
//! settings cannot be edited mid-scan from any code path in this module.

use eframe::egui::{self, Align, Layout, Margin, Panel, RichText, ScrollArea};
use nmapi::types::Protocol;

use crate::app_state::{App, PORT_PRESETS, SCAN_PROFILES};
use crate::i18n::tr;
use crate::theme::TD;
use crate::ui_kit as kit;

pub fn draw_sidebar(app: &mut App, ui: &mut egui::Ui) {
    if !app.sidebar_open {
        return;
    }
    let p = kit::pal(ui);

    // Resizable panel; the min/max pair is what stops a drag from collapsing the layout entirely.
    Panel::left("scan_sidebar")
        .resizable(true)
        .default_size(TD.sidebar_width)
        .min_size(TD.sidebar_min_width)
        .max_size(TD.sidebar_max_width)
        .frame(
            eframe::egui::Frame::new()
                .fill(p.panel)
                .inner_margin(Margin::symmetric(TD.space_5 as i8, TD.space_4 as i8)),
        )
        .show(ui, |ui| {
            let p = kit::pal(ui);
            // The scroll area is height-capped rather than free-growing: the footer buttons below it
            // would otherwise be pushed past the bottom of the panel.
            let scroll_h = (ui.available_height() - TD.sidebar_footer_reserve)
                .max(TD.sidebar_min_scroll_height);
            ScrollArea::vertical()
                .id_salt("sidebar_scroll")
                .max_height(scroll_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_enabled_ui(!app.running, |ui| {
                        kit::section_label(ui, tr("HEDEFLER"));
                        kit::gap(ui, TD.space_2);
                        let targets_resp = kit::text_field(
                            ui,
                            &mut app.settings.targets,
                            "127.0.0.1, 192.168.1.0/24, example.com",
                            ui.available_width(),
                        );
                        // Focus is request-once: the flag is consumed here, so the field does not
                        // steal focus again on the following frame.
                        if app.focus_targets_next {
                            targets_resp.request_focus();
                            app.focus_targets_next = false;
                        }
                        kit::gap(ui, TD.space_1);
                        kit::muted(ui, tr("IP, CIDR, aralık veya alan adı (virgülle ayırın)"));
                        if kit::ghost(ui, tr("Dosyadan yükle (.txt)"))
                            .on_hover_text(tr("Satır başına bir hedef; # yorum satırı"))
                            .clicked()
                        {
                            if let Some(path) = nmapi::file_dialog::open_text_file("Hedef listesi")
                            {
                                match nmapi::file_dialog::load_targets_file(&path) {
                                    Ok(list) => {
                                        app.settings.targets = list;
                                        app.toast(tr("Hedefler dosyadan yüklendi"));
                                    }
                                    Err(e) => {
                                        app.error_banner = Some(format!("Hedef dosyası: {e}"))
                                    }
                                }
                            }
                        }

                        kit::gap(ui, TD.space_6);
                        kit::divider(ui);
                        kit::gap(ui, TD.space_5);

                        kit::section_label(ui, tr("PORTLAR"));
                        kit::gap(ui, TD.space_2);
                        let cols = 2;
                        // `w` is inert: egui::Grid sizes its columns from content, not from the
                        // precomputed column width.
                        let w = (ui.available_width() - TD.space_2) / cols as f32;
                        egui::Grid::new("port_preset_grid")
                            .num_columns(cols)
                            .spacing([TD.space_2, TD.space_2])
                            .show(ui, |ui| {
                                // Active state is derived from `preset_index`, so a hand-typed port
                                // list desyncs the buttons; the field below re-syncs the index.
                                for (idx, (label, expr)) in PORT_PRESETS.iter().enumerate() {
                                    let active = app.preset_index == idx;
                                    let btn = if active {
                                        kit::primary(ui, tr(label))
                                    } else {
                                        kit::secondary(ui, tr(label))
                                    };
                                    if btn.clicked() && !expr.is_empty() {
                                        app.preset_index = idx;
                                        app.settings.ports = (*expr).to_string();
                                    }
                                    if idx % cols == cols - 1 {
                                        ui.end_row();
                                    }
                                }
                            });
                        let _ = w;
                        kitchen_ports_field(app, ui);

                        kit::gap(ui, TD.space_6);
                        kit::divider(ui);
                        kit::gap(ui, TD.space_5);

                        kit::section_label(ui, tr("PROTOKOL"));
                        kit::gap(ui, TD.space_2);
                        ui.horizontal(|ui| {
                            protocol_toggle(ui, &mut app.settings.tcp, "TCP", Protocol::Tcp);
                            protocol_toggle(ui, &mut app.settings.udp, "UDP", Protocol::Udp);
                        });

                        kit::gap(ui, TD.space_6);
                        kit::divider(ui);
                        kit::gap(ui, TD.space_5);

                        kit::section_label(ui, tr("TESPİT"));
                        kit::gap(ui, TD.space_2);
                        kit::checkbox(
                            ui,
                            &mut app.settings.service_detection,
                            tr("Servis & Banner algılama"),
                        );
                        kit::checkbox(ui, &mut app.settings.dns_lookup, tr("Ters DNS çözümleme"));
                        kit::checkbox(
                            ui,
                            &mut app.settings.host_discovery,
                            tr("Host keşfi (ön kontrol)"),
                        );
                        kit::checkbox(
                            ui,
                            &mut app.settings.os_detection,
                            tr("OS tahmini (TTL / ping)"),
                        );
                        kit::checkbox(
                            ui,
                            &mut app.settings.syn_scan,
                            tr("SYN taraması (yönetici)"),
                        );

                        kit::gap(ui, TD.space_6);
                        kit::divider(ui);
                        kit::gap(ui, TD.space_5);

                        kit::section_label(ui, tr("BETİKLER"));
                        kit::gap(ui, TD.space_2);
                        for (id, desc) in nmapi::scripts::SCRIPT_DEFS {
                            let mut on = app.settings.scripts.iter().any(|s| s == id);
                            if kit::checkbox(ui, &mut on, id)
                                .on_hover_text(*desc)
                                .changed()
                            {
                                if on {
                                    app.settings.scripts.push((*id).to_string());
                                } else {
                                    app.settings.scripts.retain(|s| s != id);
                                }
                            }
                        }
                        if app.settings.scripts.is_empty() {
                            kit::muted(
                                ui,
                                tr("Açık TCP portlarında çalışır; her betik ayrı bağlantı açar."),
                            );
                        }

                        kit::gap(ui, TD.space_6);
                        kit::divider(ui);
                        kit::gap(ui, TD.space_5);

                        kit::section_label(ui, tr("PERFORMANS"));
                        kit::gap(ui, TD.space_2);
                        ui.horizontal(|ui| {
                            // A profile counts as active only when both of its values match, since
                            // the two drag values below can drift off any preset.
                            for (label, hint, timeout, conc) in SCAN_PROFILES {
                                let active = app.settings.timeout_ms == timeout
                                    && app.settings.concurrency == conc;
                                let btn = if active {
                                    kit::primary(ui, tr(label))
                                } else {
                                    kit::secondary(ui, tr(label))
                                };
                                if btn.on_hover_text(tr(hint)).clicked() {
                                    app.settings.timeout_ms = timeout;
                                    app.settings.concurrency = conc;
                                }
                            }
                        });
                        kit::gap(ui, TD.space_4);
                        perf_row(ui, tr("Zaman aşımı"), |ui| {
                            ui.add(
                                egui::DragValue::new(&mut app.settings.timeout_ms)
                                    .range(50..=60_000)
                                    .speed(25.0)
                                    .suffix(" ms"),
                            );
                        });
                        perf_row(ui, tr("Eşzamanlılık"), |ui| {
                            ui.add(
                                egui::DragValue::new(&mut app.settings.concurrency)
                                    .range(1..=4096)
                                    .speed(5.0)
                                    .suffix(tr(" iş")),
                            );
                        });
                    });
                });

            kit::gap(ui, TD.space_4);
            kit::divider(ui);
            // Footer sits outside the scroll area and outside the `add_enabled_ui` gate: reading
            // the running state is fine, editing settings is not.
            kit::gap(ui, TD.space_4);
            if app.running {
                ui.label(
                    RichText::new(tr("Taranıyor…"))
                        .size(TD.font_caption)
                        .color(p.accent),
                );
            } else {
                ui.horizontal(|ui| {
                    if kit::secondary(ui, tr("Sıfırla")).clicked() {
                        app.reset_scan_settings();
                    }
                    if kit::secondary(ui, tr("Temizle"))
                        .on_hover_text(tr("Sonuçları Temizle"))
                        .clicked()
                    {
                        app.clear_results();
                    }
                });
            }
            let _ = p;
        });
}

/// Ports text field plus the reverse sync: typing a custom list clears the preset highlight by
/// moving `preset_index` to the trailing custom slot.
fn kitchen_ports_field(app: &mut App, ui: &mut egui::Ui) {
    let resp = kit::text_field(
        ui,
        &mut app.settings.ports,
        "1-1024, 80, 443, top100",
        ui.available_width(),
    );
    if resp.changed() {
        app.preset_index = PORT_PRESETS
            .iter()
            .position(|x| !x.1.is_empty() && x.1 == app.settings.ports)
            .unwrap_or(PORT_PRESETS.len() - 1);
    }
}

/// Toggle rendered as a real button: `egui` checkboxes would not match the accent fill, and the
/// `Protocol` argument is kept for the caller's readability only.
fn protocol_toggle(ui: &mut egui::Ui, value: &mut bool, label: &str, _proto: Protocol) {
    let btn = if *value {
        kit::primary(ui, label)
    } else {
        kit::secondary(ui, label)
    };
    if btn.clicked() {
        *value = !*value;
    }
}

/// Label on the left, control flush right: the nested right-to-left layout is why the control is
/// added instead of laid out after the label.
fn perf_row(ui: &mut egui::Ui, label: &str, add: impl FnOnce(&mut egui::Ui)) {
    let p = kit::pal(ui);
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(TD.font_body).color(p.text_muted));
        ui.with_layout(Layout::right_to_left(Align::Center), add);
    });
}
