//! Main content area: welcome screen, KPI summary, port map, and the results/hosts/warnings tables.
//! Constraint: this module only paints; filtering, sorting and exporting live on `App`, and every
//! size it uses comes from `DesignTokens` rather than a literal.

use eframe::egui::{
    self, Align, CentralPanel, Color32, FontId, Layout, RichText, ScrollArea, Sense, Stroke, Ui,
};
use nmapi::export::ExportFormat;
use nmapi::types::{HostStatus, PortState};

use crate::app_state::{fmt_duration_ms, App, SortKey, Tab, QUICK_STARTS};
use crate::i18n::tr;
use crate::theme::TD;
use crate::ui_kit as kit;

pub fn draw_workspace(app: &mut App, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    let p = kit::pal(ui);

    CentralPanel::default()
        .frame(
            eframe::egui::Frame::new()
                .fill(p.bg)
                .inner_margin(eframe::egui::Margin::same(TD.space_6 as i8)),
        )
        .show(ui, |ui| {
            // Welcome replaces the whole tab strip when there is nothing at all to show, so the
            // tables never render against an empty state.
            let empty = !app.running
                && app.results.is_empty()
                && app.hosts.is_empty()
                && app.warnings.is_empty()
                && app.report.is_none();

            if empty {
                draw_welcome(app, ui, &ctx);
            } else {
                match app.tab {
                    Tab::Results => {
                        draw_summary(app, ui);
                        kit::gap(ui, TD.space_5);
                        draw_toolbar(app, ui, &ctx);
                        kit::gap(ui, TD.space_3);
                        draw_results_table(app, ui);
                    }
                    Tab::Hosts => {
                        draw_summary(app, ui);
                        kit::gap(ui, TD.space_5);
                        draw_hosts_table(app, ui);
                    }
                    Tab::Warnings => draw_warnings(app, ui),
                }
            }
        });
}

fn draw_welcome(app: &mut App, ui: &mut Ui, ctx: &egui::Context) {
    let p = kit::pal(ui);
    // Optically centred by hand: the content height is a fixed token, so the leftover space is
    // split in half, with the top padding acting as the floor on short windows.
    let top = (ui.available_height() - TD.welcome_content_height) * 0.5;
    ui.add_space(top.max(TD.welcome_top_pad));
    ui.vertical_centered(|ui| {
        ui.set_max_width(TD.welcome_max_width);

        ui.label(
            RichText::new("TCP / UDP / SERVICE DISCOVERY")
                .size(TD.font_overline)
                .strong()
                .color(p.accent),
        );
        ui.add_space(TD.space_2);
        ui.label(
            RichText::new(tr("Taramaya başlayın"))
                .size(TD.font_display)
                .strong()
                .color(p.text),
        );
        ui.add_space(TD.space_2);
        ui.label(
            RichText::new(tr("Hedefi yaz, profili seç, tara. Sonuçlar geldikçe burada akar."))
                .size(TD.font_body)
                .color(p.text_muted),
        );
        ui.add_space(TD.space_6);

        eframe::egui::Frame::new()
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(TD.radius)
            .inner_margin(eframe::egui::Margin::symmetric(
                TD.space_4 as i8,
                TD.space_3 as i8,
            ))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("$")
                            .monospace()
                            .color(p.accent)
                            .size(TD.font_body),
                    );
                    // Width is the row's leftover space: every following widget plus the button
                    // reserves a token, which is what keeps the row from overflowing the panel.
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut app.settings.targets)
                            .hint_text("127.0.0.1, 192.168.1.0/24, example.com")
                            .desired_width(
                                ui.available_width()
                                    - TD.port_input_width
                                    - TD.compact_field_width
                                    - TD.command_reserve,
                            )
                            .frame(egui::Frame::NONE)
                            .text_color(p.text)
                            .font(FontId::monospace(TD.font_body)),
                    );
                    if app.focus_targets_next {
                        resp.request_focus();
                        app.focus_targets_next = false;
                    }
                    let ports = kit::text_field(
                        ui,
                        &mut app.settings.ports,
                        "top100",
                        TD.compact_field_width,
                    );
                    // Response is discarded on purpose: the value lands in settings directly.
                    let _ = ports;
                    if kit::primary(ui, format!("{}  (F5)", tr("Başlat"))).clicked() {
                        app.start_scan(ctx);
                    }
                });
            });

        ui.add_space(TD.space_6);
        kit::section_label(ui, tr("HIZLI BAŞLANGIÇ ŞABLONLARI"));
        ui.add_space(TD.space_3);

        // Two-column layout built from chunks instead of `Grid`: a grid would equalise row
        // heights across cards and stretch the last odd card to fill.
        let avail = ui.available_width();
        let card_w = (avail - TD.space_3) / 2.0;
        for chunk in QUICK_STARTS.chunks(2) {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = TD.space_3;
                for (title, detail, targets, ports) in chunk {
                    ui.vertical(|ui| {
                        ui.set_width(card_w);
                        // The whole card is the click target, so the Frame's response is what gets
                        // the cursor and the click handler, not the label inside it.
                        let resp = eframe::egui::Frame::new()
                            .fill(p.surface)
                            .stroke(Stroke::new(1.0, p.border))
                            .corner_radius(TD.radius)
                            .inner_margin(eframe::egui::Margin::symmetric(
                                TD.space_5 as i8,
                                TD.space_4 as i8,
                            ))
                            .show(ui, |ui| {
                                ui.vertical(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.add(beau::icons::ZAP.size(TD.icon_size).color(p.accent));
                                        ui.add_space(TD.space_2);
                                        ui.label(
                                            RichText::new(tr(title))
                                                .size(TD.font_body)
                                                .strong()
                                                .color(p.text),
                                        );
                                    });
                                    ui.add_space(TD.space_1);
                                    ui.label(
                                        RichText::new(tr(detail))
                                            .size(TD.font_caption)
                                            .color(p.text_faint),
                                    );
                                    ui.add_space(TD.space_2);
                                    ui.label(
                                        RichText::new(tr("Başlat"))
                                            .size(TD.font_caption)
                                            .color(p.accent),
                                    );
                                });
                            })
                            .response;
                        if resp
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            app.settings.targets = (*targets).into();
                            app.settings.ports = (*ports).into();
                            // Preset highlight has to follow the template's port string, or the
                            // sidebar would keep showing the previous preset as the active one.
                            app.preset_index = crate::app_state::PORT_PRESETS
                                .iter()
                                .position(|x| x.1 == *ports)
                                .unwrap_or(crate::app_state::PORT_PRESETS.len() - 1);
                            app.start_scan(ctx);
                        }
                    });
                }
            });
            ui.add_space(TD.space_3);
        }

        ui.add_space(TD.space_4);
        kit::divider(ui);
        ui.add_space(TD.space_4);
        kit::section_label(ui, tr("SON TARAMALAR"));
        ui.add_space(TD.space_2);

        if app.history.is_empty() {
            kit::muted(
                ui,
                tr("Henüz kayıtlı tarama yok. Tamamlanan her tarama burada saklanır."),
            );
        } else {
            // Load is deferred out of the loop: `load_history` needs `&mut app` while the loop is
            // still holding an immutable borrow of `app.history`.
            let mut load: Option<std::path::PathBuf> = None;
            for entry in app.history.iter().take(3) {
                let path = entry.path.clone();
                let label = format!(
                    "{}  ·  {} {}  ·  {}",
                    nmapi::export::format_unix_utc(entry.started_unix),
                    entry.open_ports,
                    tr("açık port"),
                    fmt_duration_ms(entry.duration_ms)
                );
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(label)
                            .size(TD.font_caption)
                            .color(p.text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if kit::ghost(ui, tr("Yükle")).clicked() {
                            load = Some(path);
                        }
                    });
                });
                ui.add_space(TD.space_1);
            }
            if let Some(path) = load {
                app.load_history(&path);
            }
        }

        ui.add_space(TD.space_6);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(tr("İpucu:"))
                    .size(TD.font_caption)
                    .color(p.text_faint),
            );
            kit::kbd(ui, "Ctrl+K");
            ui.label(
                RichText::new(tr("Tüm komutlara hızlıca ulaşmak için"))
                    .size(TD.font_caption)
                    .color(p.text_faint),
            );
        });
    });
}

fn draw_summary(app: &App, ui: &mut Ui) {
    let p = kit::pal(ui);
    let open = app
        .results
        .iter()
        .filter(|r| r.state.is_open_like())
        .count();
    let up = app
        .hosts
        .iter()
        .filter(|h| h.status == HostStatus::Up)
        .count();

    // Both axes use the same token so a wrapped KPI row keeps an even gutter.
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(TD.space_4, TD.space_4);
        kpi(ui, tr("Açık Port"), &open.to_string(), p.accent);
        kpi(
            ui,
            tr("Aktif Host"),
            &format!("{up}/{}", app.hosts.len()),
            p.text,
        );
        kpi(
            ui,
            tr("Toplam Sonuç"),
            &app.results.len().to_string(),
            p.text_muted,
        );
        if let Some(ms) = app.finished_ms {
            kpi(ui, tr("Süre"), &fmt_duration_ms(ms), p.text);
        }
        if !app.warnings.is_empty() {
            kpi(ui, tr("Uyarı"), &app.warnings.len().to_string(), p.warning);
        }
    });

    kit::gap(ui, TD.space_4);
    draw_port_map(app, ui);
}

fn kpi(ui: &mut Ui, label: &str, value: &str, color: Color32) {
    let p = kit::pal(ui);
    eframe::egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(TD.radius_sm)
        .inner_margin(eframe::egui::Margin::symmetric(
            TD.space_4 as i8,
            TD.space_3 as i8,
        ))
        .show(ui, |ui| {
            ui.set_min_width(TD.kpi_min_width);
            ui.label(
                RichText::new(label)
                    .size(TD.font_overline)
                    .color(p.text_faint),
            );
            ui.label(
                RichText::new(value)
                    .size(TD.font_metric)
                    .strong()
                    .color(color),
            );
        });
}

fn draw_port_map(app: &App, ui: &mut Ui) {
    let p = kit::pal(ui);
    let open: Vec<u16> = {
        let mut v: Vec<u16> = app
            .results
            .iter()
            .filter(|r| r.state.is_open_like())
            .map(|r| r.port)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    // Custom-painted widget: one allocation sized to the taller `map_height`, of which only
    // `map_track` is the bar itself. The strip left below it holds the tick labels.
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, TD.map_height), Sense::hover());
    let track = egui::Rect::from_min_size(rect.min, egui::vec2(width, TD.map_track));
    ui.painter().rect_filled(track, TD.radius_sm, p.surface);
    ui.painter().rect_stroke(
        track,
        TD.radius_sm,
        Stroke::new(1.0, p.border),
        egui::StrokeKind::Inside,
    );
    // Axis is logarithmic: a linear map would squeeze every ephemeral port into the last pixels.
    let x_of = |port: f32| {
        track.left()
            + TD.port_map_inset
            + (width - TD.port_map_inset * 2.0) * port.ln() / 65535f32.ln()
    };
    let hover_pos = resp.hover_pos();
    let mut hovered: Option<(u16, String)> = None;
    for port in &open {
        let x = x_of((*port).max(1) as f32);
        // Markers are a couple of pixels wide, so hover uses a horizontal tolerance from the
        // pointer x rather than per-marker hit rects, which would overlap on dense port sets.
        let near = hover_pos
            .is_some_and(|hp| track.contains(hp) && (hp.x - x).abs() <= TD.port_map_hit_tolerance);
        ui.painter().line_segment(
            [
                egui::pos2(
                    x,
                    track.top()
                        + if near {
                            TD.port_map_marker_near_inset
                        } else {
                            TD.port_map_marker_inset
                        },
                ),
                egui::pos2(
                    x,
                    track.bottom()
                        - if near {
                            TD.port_map_marker_near_inset
                        } else {
                            TD.port_map_marker_inset
                        },
                ),
            ],
            Stroke::new(
                if near {
                    TD.port_map_stroke_active
                } else {
                    TD.port_map_stroke
                },
                p.accent,
            ),
        );
        if near && hovered.is_none() {
            let svc = app
                .results
                .iter()
                .find(|r| r.port == *port)
                .and_then(|r| r.service.as_ref())
                .and_then(|s| s.name.as_deref())
                .unwrap_or("?");
            hovered = Some((*port, svc.to_string()));
        }
    }
    for &(tick, label) in &[
        (1u16, "1"),
        (80, "80"),
        (443, "443"),
        (1024, "1024"),
        (8080, "8080"),
        (65535, "65535"),
    ] {
        ui.painter().text(
            egui::pos2(x_of(tick as f32), track.bottom() + TD.port_map_label_offset),
            egui::Align2::CENTER_CENTER,
            label,
            FontId::monospace(TD.font_overline),
            p.text_faint,
        );
    }
    // Tooltip is attached last: it consumes the response by value, and the lookup above still
    // needs `resp.hover_pos()`.
    if let Some((port, svc)) = hovered {
        resp.on_hover_text(format!("Port {port} · {svc}"));
    }
}

fn draw_toolbar(app: &mut App, ui: &mut Ui, _ctx: &egui::Context) {
    let p = kit::pal(ui);
    ui.horizontal(|ui| {
        if kit::checkbox(ui, &mut app.settings.show_closed, tr("Kapalıları göster")).changed() {
            app.rebuild_filter();
            app.persist();
        }
        let search = kit::text_field(
            ui,
            &mut app.search,
            tr("Ara: port, servis, IP… (Ctrl+F)"),
            TD.search_width,
        );
        if app.focus_search_next {
            search.request_focus();
            app.focus_search_next = false;
        }
        if search.changed() {
            app.rebuild_filter();
        }
        if !app.search.is_empty() && kit::ghost(ui, "×").clicked() {
            app.search.clear();
            app.rebuild_filter();
        }

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add_enabled_ui(app.report.is_some(), |ui| {
                ui.menu_button(RichText::new(tr("Dışa Aktar")).color(p.text), |ui| {
                    if ui.button("JSON").clicked() {
                        app.export(ExportFormat::Json);
                        ui.close();
                    }
                    if ui.button("CSV").clicked() {
                        app.export(ExportFormat::Csv);
                        ui.close();
                    }
                    if ui.button("TXT").clicked() {
                        app.export(ExportFormat::Text);
                        ui.close();
                    }
                    if ui.button("XML").clicked() {
                        app.export(ExportFormat::Xml);
                        ui.close();
                    }
                });
            });
        });
    });

    // The toast has no input event to wake egui, so a repaint is scheduled while it is on screen.
    if let Some((msg, when)) = &app.status_toast {
        if when.elapsed().as_secs_f32() < 4.0 {
            kit::gap(ui, TD.space_2);
            ui.label(RichText::new(msg).size(TD.font_caption).color(p.accent));
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(200));
        } else {
            app.status_toast = None;
        }
    }
}

fn cell_text(
    ui: &mut Ui,
    width: f32,
    height: f32,
    text: &str,
    size: f32,
    color: Color32,
    mono: bool,
) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, height),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.add_space(TD.cell_pad);
            let mut r = RichText::new(text).size(size).color(color);
            if mono {
                r = r.monospace();
            }
            ui.label(r);
        },
    );
}

fn draw_results_table(app: &mut App, ui: &mut Ui) {
    let p = kit::pal(ui);
    if app.filtered.is_empty() {
        kit::empty_state(
            ui,
            if app.results.is_empty() {
                tr("Tarama devam ediyor, sonuçlar bekleniyor…")
            } else {
                tr("Mevcut filtreyle eşleşen sonuç yok.")
            },
            "",
        );
        return;
    }
    // Column widths are fractions of the available width, not tokens: the table has to fill
    // whatever the side panels leave behind.
    let w = ui.available_width();
    let cols = [
        (tr("HOST"), w * 0.22, Some(SortKey::HostPort)),
        (tr("PORT"), w * 0.13, Some(SortKey::Port)),
        (tr("DURUM"), w * 0.14, Some(SortKey::State)),
        (tr("SERVİS"), w * 0.23, Some(SortKey::Service)),
        (tr("GECİKME"), w * 0.09, None),
        (tr("DETAY / BANNER"), w * 0.19, None),
    ];
    eframe::egui::Frame::new()
        .fill(p.panel)
        .corner_radius(TD.radius_sm)
        .inner_margin(eframe::egui::Margin::symmetric(TD.space_2 as i8, 0))
        .show(ui, |ui| {
            ui.set_min_height(TD.header_height);
            ui.horizontal(|ui| {
                // Zero spacing because each cell width already carries its own padding token.
                ui.spacing_mut().item_spacing.x = 0.0;
                for (i, (title, cw, key)) in cols.iter().enumerate() {
                    let arrow = match key {
                        Some(k) if *k == app.sort_key => {
                            if app.sort_asc {
                                " ^"
                            } else {
                                " v"
                            }
                        }
                        _ => "",
                    };
                    let resp = ui
                        .allocate_ui_with_layout(
                            egui::vec2(*cw, TD.header_height),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.add_space(TD.header_pad);
                                ui.label(
                                    RichText::new(format!("{title}{arrow}"))
                                        .size(TD.font_overline)
                                        .strong()
                                        .color(if key.is_some() {
                                            p.text_muted
                                        } else {
                                            p.text_faint
                                        }),
                                );
                            },
                        )
                        .response;
                    if let Some(k) = key {
                        // The label is not clickable, so the header gets its own interaction over
                        // the same rect. The id is salted with the column index to keep the six
                        // headers from clashing in egui's id map.
                        let click =
                            ui.interact(resp.rect, ui.scope_id().with(("hdr", i)), Sense::click());
                        if click
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            if app.sort_key == *k {
                                app.sort_asc = !app.sort_asc;
                            } else {
                                app.sort_key = *k;
                                app.sort_asc = true;
                            }
                            app.rebuild_filter();
                        }
                    }
                }
            });
        });
    kit::gap(ui, TD.space_1);
    // `show_rows` virtualises, so the row height given here must match what the cells draw.
    let row_h = TD.row_height;
    let mut clicked_row: Option<usize> = None;
    ScrollArea::vertical()
        .id_salt("results_scroll")
        .auto_shrink([false, false])
        .show_rows(ui, row_h, app.filtered.len(), |ui, range| {
            for row_pos in range {
                let idx = app.filtered[row_pos];
                let r = &app.results[idx];
                let selected = app.selected_result == Some(idx);
                let (rect, resp) =
                    ui.allocate_exact_size(egui::vec2(ui.available_width(), row_h), Sense::click());
                let hovered = resp.hovered();
                kit::row_hover(ui, rect, selected, hovered);
                let p2 = kit::pal(ui);
                let host = r.host.to_string();
                let port = format!("{}/{}", r.port, r.protocol.as_str());
                let state = r.state;
                let svc = r.service_label();
                let lat = r
                    .latency_ms
                    .map(|ms| format!("{ms} ms"))
                    .unwrap_or_else(|| "-".into());
                let detail = r
                    .service
                    .as_ref()
                    .and_then(|s| s.cpe.first())
                    .map(|c| c.as_str())
                    .or_else(|| r.service.as_ref().and_then(|s| s.product.as_deref()))
                    .or(r.banner.as_deref())
                    .unwrap_or(&r.reason)
                    .to_string();
                // Cells are laid out inside the already-allocated rect, so the row keeps its own
                // click response and the fixed column widths line up with the header above.
                ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
                    ui.horizontal_centered(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        cell_text(ui, cols[0].1, row_h, &host, TD.font_mono, p2.text, true);
                        cell_text(ui, cols[1].1, row_h, &port, TD.font_mono, p2.text, true);
                        ui.allocate_ui_with_layout(
                            egui::vec2(cols[2].1, row_h),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.add_space(TD.cell_pad);
                                let color = match state {
                                    PortState::Open => p2.success,
                                    PortState::OpenFiltered => p2.accent,
                                    PortState::Filtered => p2.warning,
                                    PortState::Closed => p2.text_faint,
                                    PortState::Unknown => p2.text_faint,
                                };
                                kit::badge(ui, state.as_str(), color);
                            },
                        );
                        cell_text(
                            ui,
                            cols[3].1,
                            row_h,
                            if svc.is_empty() { "-" } else { &svc },
                            TD.font_body,
                            p2.text,
                            false,
                        );
                        cell_text(
                            ui,
                            cols[4].1,
                            row_h,
                            &lat,
                            TD.font_caption,
                            p2.text_muted,
                            true,
                        );
                        cell_text(
                            ui,
                            cols[5].1,
                            row_h,
                            &detail,
                            TD.font_caption,
                            p2.text_muted,
                            false,
                        );
                    });
                });
                // Copy out of the result before the context menu closure: the closure outlives the
                // borrow of `app.results` painted above and needs `app` mutably for the filter.
                let host_str = host.clone();
                let port_num = r.port;
                let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                if resp.clicked() {
                    clicked_row = Some(idx);
                }
                resp.context_menu(|ui| {
                    if ui.button(tr("Satırı kopyala (host:port)")).clicked() {
                        ui.ctx().copy_text(format!("{host_str}:{port}"));
                        ui.close();
                    }
                    if ui.button(tr("Adresi kopyala")).clicked() {
                        ui.ctx().copy_text(host_str.clone());
                        ui.close();
                    }
                    if ui.button(tr("Portu filtre olarak ara")).clicked() {
                        app.search = port_num.to_string();
                        app.rebuild_filter();
                        ui.close();
                    }
                });
            }
        });
    // Row clicks are collected and applied after the pass: selection mutates `app` while the
    // scroll closure is still borrowing the results.
    if let Some(idx) = clicked_row {
        app.selected_result = if app.selected_result == Some(idx) {
            None
        } else {
            Some(idx)
        };
    }
}

fn draw_hosts_table(app: &App, ui: &mut Ui) {
    let p = kit::pal(ui);
    if app.hosts.is_empty() {
        kit::empty_state(ui, tr("Henüz host özeti yok."), "");
        return;
    }
    let w = ui.available_width();
    let cols = [
        (tr("IP ADRESİ"), w * 0.22),
        (tr("ALAN ADI"), w * 0.24),
        (tr("DURUM"), w * 0.12),
        ("OS (TTL)", w * 0.24),
        (tr("AÇIK PORT"), w * 0.10),
        (tr("DENENEN"), w * 0.08),
    ];
    eframe::egui::Frame::new()
        .fill(p.panel)
        .corner_radius(TD.radius_sm)
        .inner_margin(eframe::egui::Margin::symmetric(TD.space_2 as i8, 0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                for (title, cw) in cols {
                    ui.allocate_ui_with_layout(
                        egui::vec2(cw, TD.header_height),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.add_space(TD.header_pad);
                            ui.label(
                                RichText::new(title)
                                    .size(TD.font_overline)
                                    .strong()
                                    .color(p.text_muted),
                            );
                        },
                    );
                }
            });
        });
    kit::gap(ui, TD.space_1);
    // Distinct scroll salts: the two tables never render together, but the ids must not collide
    // across frames or egui would carry a scroll offset from one tab to the other.
    ScrollArea::vertical()
        .id_salt("hosts_scroll")
        .auto_shrink([false, false])
        .show_rows(ui, TD.row_height, app.hosts.len(), |ui, range| {
            for i in range {
                let h = &app.hosts[i];
                let (rect, resp) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), TD.row_height),
                    Sense::hover(),
                );
                kit::row_hover(ui, rect, false, resp.hovered());
                let p2 = kit::pal(ui);
                ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
                    ui.horizontal_centered(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        cell_text(
                            ui,
                            cols[0].1,
                            TD.row_height,
                            &h.host.to_string(),
                            TD.font_mono,
                            p2.text,
                            true,
                        );
                        cell_text(
                            ui,
                            cols[1].1,
                            TD.row_height,
                            h.hostname.as_deref().unwrap_or("-"),
                            TD.font_body,
                            p2.text_muted,
                            false,
                        );
                        ui.allocate_ui_with_layout(
                            egui::vec2(cols[2].1, TD.row_height),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.add_space(TD.cell_pad);
                                let color = match h.status {
                                    HostStatus::Up => p2.success,
                                    HostStatus::Down => p2.danger,
                                    HostStatus::Unknown => p2.text_muted,
                                };
                                kit::badge(ui, h.status.as_str(), color);
                            },
                        );
                        cell_text(
                            ui,
                            cols[3].1,
                            TD.row_height,
                            h.os_guess.as_deref().unwrap_or("-"),
                            TD.font_caption,
                            p2.text_muted,
                            false,
                        );
                        cell_text(
                            ui,
                            cols[4].1,
                            TD.row_height,
                            &h.open_ports.to_string(),
                            TD.font_mono,
                            if h.open_ports > 0 {
                                p2.accent
                            } else {
                                p2.text_muted
                            },
                            true,
                        );
                        cell_text(
                            ui,
                            cols[5].1,
                            TD.row_height,
                            &h.probed_ports.to_string(),
                            TD.font_mono,
                            p2.text_muted,
                            true,
                        );
                    });
                });
            }
        });
}

fn draw_warnings(app: &App, ui: &mut Ui) {
    let p = kit::pal(ui);
    if app.warnings.is_empty() {
        kit::empty_state(ui, tr("Tarama sırasında herhangi bir uyarı oluşmadı."), "");
        return;
    }
    ScrollArea::vertical().show(ui, |ui| {
        for w in &app.warnings {
            kit::card(ui, |ui| {
                ui.label(RichText::new(w).size(TD.font_body).color(p.text));
            });
            kit::gap(ui, TD.space_2);
        }
    });
}
