//! Top chrome: the brand/nav bar plus the status bar and error banner.
//! Constraint: this module only paints chrome; every state change goes through a `CommandId` or an
//! `App` method, so keyboard shortcuts and the command palette stay the single source of actions.

use eframe::egui::{self, Align, Layout, Margin, Panel, RichText};
use nmapi::types::{TOOL_NAME, TOOL_VERSION};

use crate::app_state::{App, CommandId, Tab};
use crate::i18n::tr;
use crate::theme::TD;
use crate::ui_kit as kit;

pub fn draw_top_bar(app: &mut App, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    let p = kit::pal(ui);

    Panel::top("top_chrome")
        .exact_size(TD.topbar_height)
        .frame(
            eframe::egui::Frame::new()
                .fill(p.panel)
                .inner_margin(Margin::symmetric(TD.space_5 as i8, 0)),
        )
        .show(ui, |ui| {
            let p = kit::pal(ui);
            ui.horizontal_centered(|ui| {
                // Painted rather than added as a widget: no id, no widget slot, no interaction.
                let (dot, _) = ui.allocate_exact_size(
                    egui::vec2(TD.brand_dot, TD.brand_dot),
                    egui::Sense::hover(),
                );
                ui.painter()
                    .circle_filled(dot.center(), TD.brand_dot_radius, p.accent);
                ui.painter()
                    .circle_filled(dot.center(), TD.brand_dot_inner, p.on_accent);
                ui.add_space(TD.space_2);
                ui.label(
                    RichText::new(TOOL_NAME)
                        .size(TD.font_brand)
                        .strong()
                        .color(p.text),
                );
                ui.label(
                    RichText::new(format!("v{TOOL_VERSION}"))
                        .size(TD.font_overline)
                        .color(p.text_faint),
                );
                ui.add_space(TD.space_6);
                let _ = ui.separator();
                ui.add_space(TD.space_4);

                // Counts are baked into the labels here, so the strip repaints whenever results change.
                let tabs = [
                    (
                        Tab::Results,
                        format!("{} ({})", tr("Sonuçlar"), app.results.len()),
                    ),
                    (
                        Tab::Hosts,
                        format!("{} ({})", tr("Hostlar"), app.hosts.len()),
                    ),
                    (
                        Tab::Warnings,
                        format!("{} ({})", tr("Uyarılar"), app.warnings.len()),
                    ),
                ];
                for (t, label) in tabs {
                    if kit::tab(ui, &label, app.tab == t).clicked() {
                        app.tab = t;
                    }
                    ui.add_space(TD.space_1);
                }

                // Right-to-left layout so the trailing controls hug the edge; items are added in
                // reverse visual order for that reason.
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let cmd = beau::Button::new(tr("Komutlar"))
                        .ghost()
                        .icon(beau::icons::COMMAND)
                        .trailing("Ctrl K");
                    // Focus is deferred by a flag: the palette window does not exist yet this frame,
                    // so its text field can only grab focus on the next one.
                    if ui.add(cmd).on_hover_text(tr("Komut paletini aç")).clicked() {
                        app.palette_open = true;
                        app.palette_query.clear();
                        app.palette_selected = 0;
                        app.palette_focus_next = true;
                    }
                    let theme_label = if app.dark {
                        tr("Açık Tema")
                    } else {
                        tr("Koyu Tema")
                    };
                    let theme_icon = if app.dark {
                        beau::icons::SUN
                    } else {
                        beau::icons::MOON
                    };
                    if ui
                        .add(beau::Button::new(theme_label).ghost().icon(theme_icon))
                        .clicked()
                    {
                        app.execute_command(&ctx, CommandId::ToggleTheme);
                    }
                    let lang = if app.settings.language == "en" {
                        "TR"
                    } else {
                        "EN"
                    };
                    if ui
                        .add(beau::Button::new(lang).ghost().icon(beau::icons::GLOBE))
                        .on_hover_text("Language / Dil")
                        .clicked()
                    {
                        app.execute_command(&ctx, CommandId::ToggleLanguage);
                    }
                });
            });
        });

    // Progress line is painted into the parent panel, not inside the bar's own layout, so it adds
    // no extra horizontal inset and stays flush with the window edges.
    if app.running {
        let frac = if app.progress_total > 0 {
            (app.progress_done as f32 / app.progress_total as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let (rect, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width(), TD.progress_height),
            egui::Sense::hover(),
        );
        ui.painter().rect_filled(rect, 0.0, p.surface);
        let filled =
            egui::Rect::from_min_size(rect.min, egui::vec2(rect.width() * frac, rect.height()));
        ui.painter().rect_filled(filled, 0.0, p.accent);
    }
}

pub fn draw_status_bar(app: &mut App, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    let p = kit::pal(ui);

    // Must be declared before the bottom panel: egui panels claim screen space in call order, and
    // a `Panel::top` added later would overlap what is already laid out.
    if let Some(err) = app.error_banner.clone() {
        Panel::top("error_banner")
            .frame(
                eframe::egui::Frame::new()
                    .fill(egui::Color32::from_rgba_unmultiplied(
                        p.danger.r(),
                        p.danger.g(),
                        p.danger.b(),
                        24,
                    ))
                    .inner_margin(Margin::symmetric(TD.space_5 as i8, 6)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("!")
                            .color(p.danger)
                            .strong()
                            .size(TD.font_body),
                    );
                    ui.label(RichText::new(err).size(TD.font_body).color(p.danger));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if kit::ghost(ui, tr("Kapat")).clicked() {
                            app.error_banner = None;
                        }
                    });
                });
            });
    }

    Panel::bottom("status_bar")
        .exact_size(TD.statusbar_height)
        .frame(
            eframe::egui::Frame::new()
                .fill(p.panel)
                .inner_margin(Margin::symmetric(TD.space_5 as i8, 0)),
        )
        .show(ui, |ui| {
            let p = kit::pal(ui);
            ui.horizontal_centered(|ui| {
                // Status dot colour is derived, not stored: running beats a non-empty result set.
                let (dot, _) = ui.allocate_exact_size(
                    egui::vec2(TD.status_dot, TD.status_dot),
                    egui::Sense::hover(),
                );
                let color = if app.running {
                    p.accent
                } else if !app.results.is_empty() {
                    p.success
                } else {
                    p.text_faint
                };
                ui.painter()
                    .circle_filled(dot.center(), TD.status_dot_radius, color);
                ui.add_space(TD.space_2);
                let status = if app.phase_text.is_empty() {
                    "Hazır".to_string()
                } else {
                    app.phase_text.clone()
                };
                ui.label(
                    RichText::new(status)
                        .size(TD.font_caption)
                        .color(p.text_muted),
                );

                if app.running && app.progress_total > 0 {
                    ui.add_space(TD.space_4);
                    ui.label(
                        RichText::new(format!("{}/{}", app.progress_done, app.progress_total))
                            .monospace()
                            .size(TD.font_caption)
                            .color(p.text_faint),
                    );
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let p = kit::pal(ui);
                    let summary = format!(
                        "{}: {}  ·  {}: {}",
                        tr("açık port"),
                        app.results
                            .iter()
                            .filter(|r| r.state.is_open_like())
                            .count(),
                        tr("host"),
                        app.hosts.len()
                    );
                    ui.label(
                        RichText::new(summary)
                            .size(TD.font_caption)
                            .color(p.text_faint),
                    );
                    // One slot, two controls: the button swaps in place so the bar does not reflow.
                    if app.running {
                        ui.add_space(TD.space_4);
                        if kit::danger(ui, tr("Durdur")).clicked() {
                            app.stop_scan();
                        }
                    } else {
                        ui.add_space(TD.space_4);
                        if kit::primary(ui, tr("Taramayı Başlat")).clicked() {
                            app.start_scan(&ctx);
                        }
                    }
                });
            });
        });
}
