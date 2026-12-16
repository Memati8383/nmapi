//! Global keyboard shortcuts plus the command palette, shortcuts and about modals.
//! Constraint: shortcuts are read once per frame from `ctx.input`, and Escape dismisses overlays in
//! a fixed order, so keyboard state is never handled inside the modal bodies themselves.

use eframe::egui::{self, Align, Color32, Frame, Key, Layout, Margin, RichText, ScrollArea};

use crate::app_state::{App, CommandId};
use crate::i18n::tr;
use crate::theme::TD;
use crate::ui_kit as kit;

pub fn handle_shortcuts(app: &mut App, ctx: &egui::Context) {
    // `modifiers.command` maps to Ctrl on Windows/Linux and Cmd on macOS; reading `ctrl` instead
    // would break the shortcut on macOS.
    let ctrl_k = ctx.input(|i| i.modifiers.command && i.key_pressed(Key::K));
    let ctrl_b = ctx.input(|i| i.modifiers.command && i.key_pressed(Key::B));
    let ctrl_f = ctx.input(|i| i.modifiers.command && i.key_pressed(Key::F));
    let ctrl_h = ctx.input(|i| i.modifiers.command && i.key_pressed(Key::H));
    let f5 = ctx.input(|i| i.key_pressed(Key::F5));
    let f1 = ctx.input(|i| i.key_pressed(Key::F1));
    let esc = ctx.input(|i| i.key_pressed(Key::Escape));

    // Query and selection are reset on open, so a reopened palette never starts on stale state.
    if ctrl_k {
        app.palette_open = !app.palette_open;
        if app.palette_open {
            app.palette_query.clear();
            app.palette_selected = 0;
            app.palette_focus_next = true;
        }
    }
    if ctrl_b {
        app.execute_command(ctx, CommandId::ToggleSidebar);
    }
    if ctrl_f {
        app.execute_command(ctx, CommandId::FocusSearch);
    }
    if ctrl_h {
        app.execute_command(ctx, CommandId::OpenHistory);
    }
    if f5 {
        app.execute_command(ctx, CommandId::StartOrStopScan);
    }
    if f1 {
        app.shortcuts_open = !app.shortcuts_open;
    }
    // Escape closes exactly one layer, most transient first: overlays, then the detail panel.
    // The order matters or a single press would dismiss the whole stack at once.
    if esc {
        if app.palette_open {
            app.palette_open = false;
        } else if app.shortcuts_open {
            app.shortcuts_open = false;
        } else if app.about_open {
            app.about_open = false;
        } else if app.diff_open {
            app.diff_open = false;
        } else if app.history_open {
            app.history_open = false;
        } else if app.selected_result.is_some() {
            app.selected_result = None;
        }
    }
}

/// Draw order is also paint order: the palette is the topmost layer, so it comes first.
pub fn draw_modals(app: &mut App, ctx: &egui::Context) {
    draw_command_palette(app, ctx);
    draw_shortcuts(app, ctx);
    draw_about(app, ctx);
}

struct PaletteItem {
    id: CommandId,
    title: String,
    subtitle: String,
    shortcut: &'static str,
    enabled: bool,
}

/// Builds the full command list per frame; `enabled` is what greys out actions that cannot run
/// against the current state (scanning in progress, no report yet).
fn palette_items(app: &App) -> Vec<PaletteItem> {
    let en = crate::i18n::language() == crate::i18n::Lang::En;
    let has_report = app.report.is_some();
    let has_results = !app.results.is_empty() || has_report;
    let mut out = vec![
        PaletteItem {
            id: CommandId::StartOrStopScan,
            title: tr(if app.running {
                "Taramayı Durdur"
            } else {
                "Taramayı Başlat"
            })
            .to_string(),
            subtitle: tr("Mevcut hedefler ve portlarla taramayı başlat/durdur").to_string(),
            shortcut: "F5",
            enabled: true,
        },
        PaletteItem {
            id: CommandId::ToggleSidebar,
            title: tr(if app.sidebar_open {
                "Kenar Çubuğunu Gizle"
            } else {
                "Kenar Çubuğunu Göster"
            })
            .to_string(),
            subtitle: tr("Tarama ayarları kenar çubuğunu aç veya kapat").to_string(),
            shortcut: "Ctrl+B",
            enabled: true,
        },
        PaletteItem {
            id: CommandId::ToggleTheme,
            title: tr(if app.dark {
                "Açık Temaya Geç"
            } else {
                "Koyu Temaya Geç"
            })
            .to_string(),
            subtitle: tr("Uygulama renk temasını değiştir").to_string(),
            shortcut: "",
            enabled: true,
        },
        PaletteItem {
            id: CommandId::ToggleLanguage,
            title: if en {
                "Switch to Turkish".into()
            } else {
                "İngilizceye Geç".into()
            },
            subtitle: if en {
                "Change the interface language to Turkish".into()
            } else {
                "Change the interface language to English".into()
            },
            shortcut: "",
            enabled: true,
        },
        PaletteItem {
            id: CommandId::ToggleShowClosed,
            title: tr("Kapalı Portları Göster / Gizle").to_string(),
            subtitle: tr("Sonuç tablosunda kapalı portların görünürlüğünü değiştir").to_string(),
            shortcut: "",
            enabled: true,
        },
        PaletteItem {
            id: CommandId::FocusSearch,
            title: tr("Sonuçlarda Ara").to_string(),
            subtitle: tr("Sonuçlarda arama kutusuna odaklan").to_string(),
            shortcut: "Ctrl+F",
            enabled: true,
        },
        PaletteItem {
            id: CommandId::FocusTargets,
            title: tr("Hedef Girişine Odaklan").to_string(),
            subtitle: tr("Sol paneldeki hedef kutusunu aç ve odaklan").to_string(),
            shortcut: "",
            enabled: !app.running,
        },
    ];
    let quick = [
        (
            CommandId::QuickLocalhost,
            "Hızlı Tarama: Bu Bilgisayar (127.0.0.1)",
            "127.0.0.1 üzerinde ilk 1024 portu tara",
        ),
        (
            CommandId::QuickLocalNet,
            "Hızlı Tarama: Yerel Ağ (192.168.1.0/24)",
            "Yerel ağda top100 port taraması başlat",
        ),
        (
            CommandId::QuickWeb,
            "Hızlı Tarama: Web Sunucusu",
            "127.0.0.1 üzerinde 80, 443, 8080, 8443 portlarını tara",
        ),
    ];
    for (id, title, sub) in quick {
        out.push(PaletteItem {
            id,
            title: tr(title).to_string(),
            subtitle: tr(sub).to_string(),
            shortcut: "",
            enabled: !app.running,
        });
    }
    let exports = [
        (
            CommandId::ExportJson,
            "JSON Olarak Dışa Aktar",
            "Tarama raporunu .json dosyasına kaydet",
        ),
        (
            CommandId::ExportCsv,
            "CSV Olarak Dışa Aktar",
            "Tarama raporunu .csv tablosuna kaydet",
        ),
        (
            CommandId::ExportText,
            "Metin (.txt) Olarak Dışa Aktar",
            "İnsan tarafından okunabilir rapor oluştur",
        ),
        (
            CommandId::ExportXml,
            "XML (.xml) Olarak Dışa Aktar",
            "Nmap uyumlu XML raporu kaydet",
        ),
    ];
    for (id, title, sub) in exports {
        out.push(PaletteItem {
            id,
            title: tr(title).to_string(),
            subtitle: tr(sub).to_string(),
            shortcut: "",
            enabled: has_report,
        });
    }
    out.push(PaletteItem {
        id: CommandId::ClearResults,
        title: tr("Sonuçları Temizle").to_string(),
        subtitle: tr("Mevcut tarama sonuçlarını sıfırla").to_string(),
        shortcut: "",
        enabled: !app.running && has_results,
    });
    out.push(PaletteItem {
        id: CommandId::ResetSettings,
        title: tr("Ayarları Varsayılana Sıfırla").to_string(),
        subtitle: tr("Tüm tarama seçeneklerini fabrika ayarlarına döndür").to_string(),
        shortcut: "",
        enabled: !app.running,
    });
    out.push(PaletteItem {
        id: CommandId::OpenHistory,
        title: tr("Tarama Geçmişi").to_string(),
        subtitle: tr("Kayıtlı taramaları yükle veya mevcut raporla karşılaştır").to_string(),
        shortcut: "Ctrl+H",
        enabled: true,
    });
    out.push(PaletteItem {
        id: CommandId::OpenShortcuts,
        title: tr("Klavye Kısayolları").to_string(),
        subtitle: tr("Tüm kısayol tuşlarını görüntüle").to_string(),
        shortcut: "F1",
        enabled: true,
    });
    out.push(PaletteItem {
        id: CommandId::OpenAbout,
        title: tr("Hakkında").to_string(),
        subtitle: tr("Uygulama sürümü ve bilgileri").to_string(),
        shortcut: "",
        enabled: true,
    });
    out
}

fn draw_command_palette(app: &mut App, ctx: &egui::Context) {
    if !app.palette_open {
        return;
    }
    let q = app.palette_query.trim().to_lowercase();
    let items: Vec<PaletteItem> = palette_items(app)
        .into_iter()
        .filter(|it| {
            q.is_empty()
                || it.title.to_lowercase().contains(&q)
                || it.subtitle.to_lowercase().contains(&q)
        })
        .collect();
    // Filtering can shrink the list under the cursor, so the selection index is clamped before
    // the arrow keys and Enter read it.
    if !items.is_empty() && app.palette_selected >= items.len() {
        app.palette_selected = items.len() - 1;
    }
    // Modulo arithmetic wraps the selection; the empty-list guard keeps it from dividing by zero.
    if ctx.input(|i| i.key_pressed(Key::ArrowDown)) && !items.is_empty() {
        app.palette_selected = (app.palette_selected + 1) % items.len();
    }
    if ctx.input(|i| i.key_pressed(Key::ArrowUp)) && !items.is_empty() {
        app.palette_selected = (app.palette_selected + items.len() - 1) % items.len();
    }
    let enter = ctx.input(|i| i.key_pressed(Key::Enter));
    let mut chosen: Option<CommandId> = None;
    let mut open = app.palette_open;

    kit::modal(
        ctx,
        "command_palette",
        tr("Komut Paleti"),
        &mut open,
        TD.palette_width,
        |ui| {
            let p = kit::pal(ui);
            let resp = kit::text_field(
                ui,
                &mut app.palette_query,
                tr("Komut ara… (örn. tema, dışa aktar, tara)"),
                ui.available_width(),
            );
            // Focus flag is set by whoever opened the palette; the window does not exist until
            // this frame, so the request has to happen here rather than at the open site.
            if app.palette_focus_next {
                resp.request_focus();
                app.palette_focus_next = false;
            }
            // Typing resets the cursor to the top of the new result list.
            if resp.changed() {
                app.palette_selected = 0;
            }
            kit::gap(ui, TD.space_3);
            ScrollArea::vertical()
                .max_height(TD.palette_max_height)
                .show(ui, |ui| {
                    if items.is_empty() {
                        kit::muted(ui, tr("Eşleşen komut bulunamadı."));
                        return;
                    }
                    for (idx, it) in items.iter().enumerate() {
                        let selected = idx == app.palette_selected;
                        let bg = if selected {
                            p.selection
                        } else {
                            Color32::TRANSPARENT
                        };
                        let frame = Frame::new()
                            .fill(bg)
                            .corner_radius(TD.radius_sm)
                            .inner_margin(Margin::symmetric(10, 6));
                        let rr = frame
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(
                                            RichText::new(&it.title)
                                                .size(TD.font_body)
                                                .strong()
                                                .color(if it.enabled {
                                                    p.text
                                                } else {
                                                    p.text_faint
                                                }),
                                        );
                                        ui.label(
                                            RichText::new(&it.subtitle)
                                                .size(TD.font_caption)
                                                .color(p.text_faint),
                                        );
                                    });
                                    if !it.shortcut.is_empty() {
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| kit::kbd(ui, it.shortcut),
                                        );
                                    }
                                });
                            })
                            .response;
                        // A Frame's response is not clickable on its own, so interaction is
                        // registered over the row rect. Disabled rows are left inert by design.
                        if it.enabled && rr.interact(egui::Sense::click()).clicked() {
                            chosen = Some(it.id);
                        }
                        // Enter mirrors a click on the highlighted row only.
                        if selected && enter && it.enabled {
                            chosen = Some(it.id);
                        }
                    }
                });
        },
    );
    // The command runs after the modal has closed: `execute_command` mutates app state that the
    // open window was just reading.
    app.palette_open = open;
    if let Some(id) = chosen {
        app.palette_open = false;
        app.execute_command(ctx, id);
    }
}

fn draw_shortcuts(app: &mut App, ctx: &egui::Context) {
    if !app.shortcuts_open {
        return;
    }
    let mut open = app.shortcuts_open;
    kit::modal(
        ctx,
        "shortcuts_modal",
        tr("Klavye Kısayolları"),
        &mut open,
        TD.palette_width,
        |ui| {
            let p = kit::pal(ui);
            let rows = [
                ("F5", tr("Taramayı başlat / durdur")),
                ("Ctrl+K", tr("Komut paletini aç")),
                ("Ctrl+B", tr("Sol ayar panelini aç / kapat")),
                ("Ctrl+F", tr("Sonuçlarda arama kutusuna odaklan")),
                ("Ctrl+H", tr("Tarama geçmişi…")),
                ("F1", tr("Klavye kısayollarını göster")),
                ("Esc", tr("Açık pencereyi veya detay panelini kapat")),
            ];
            // Keycaps first in a fixed-width column: rows are not laid out in a grid, so the
            // leading space has to come from the kbd widget itself.
            for (key, desc) in rows {
                ui.horizontal(|ui| {
                    kit::kbd(ui, key);
                    ui.add_space(TD.space_4);
                    ui.label(RichText::new(desc).size(TD.font_body).color(p.text));
                });
                kit::gap(ui, TD.space_2);
            }
        },
    );
    app.shortcuts_open = open;
}

fn draw_about(app: &mut App, ctx: &egui::Context) {
    if !app.about_open {
        return;
    }
    let mut open = app.about_open;
    kit::modal(
        ctx,
        "about_modal",
        tr("Hakkında"),
        &mut open,
        TD.modal_width,
        |ui| {
            let p2 = kit::pal(ui);
            ui.label(
                RichText::new(format!(
                    "{} v{}",
                    nmapi::types::TOOL_NAME,
                    nmapi::types::TOOL_VERSION
                ))
                .size(TD.font_title)
                .strong()
                .color(p2.text),
            );
            kit::gap(ui, TD.space_2);
            ui.label(
                RichText::new(tr(
                    "Rust + Tokio + egui ile geliştirilmiş modern TCP/UDP ağ ve port tarayıcı.",
                ))
                .size(TD.font_body)
                .color(p2.text_muted),
            );
            kit::gap(ui, TD.space_4);
            // `ui.close()` closes the enclosing window, which is what flips the `open` flag the
            // caller passed in.
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if kit::secondary(ui, tr("Kapat")).clicked() {
                    ui.close();
                }
            });
        },
    );
    app.about_open = open;
}
