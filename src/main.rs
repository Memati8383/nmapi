//! GUI entry point: settings load, viewport setup and the egui frame order.
//! Everything here is presentation; the scan engine lives in the `nmapi` library.

// Release builds link against the Windows GUI subsystem: no console appears, so
// nothing may rely on stdout. Debug builds keep it for panics and logs.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use nmapi::types::{TOOL_NAME, TOOL_VERSION};

mod app_state;
mod i18n;
mod theme;
mod ui_history;
mod ui_inspector;
mod ui_kit;
mod ui_modals;
mod ui_sidebar;
mod ui_top;
mod ui_workspace;

use app_state::App;
use theme::TD;

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.handle_events();
        ui_modals::handle_shortcuts(self, &ctx);

        if let Some(size) = ctx.input(|i| i.viewport().inner_rect.map(|r| r.size())) {
            self.settings.window_size = [size.x, size.y];
        }

        // Panel order is load-bearing: each panel takes its space off the rect
        // the previous one left, so the workspace must come last. Drawn in any
        // other order the right panel, status bar and error banner get zero space.
        ui_top::draw_top_bar(self, ui);
        ui_sidebar::draw_sidebar(self, ui);
        ui_inspector::draw_inspector(self, ui);
        ui_top::draw_status_bar(self, ui);
        ui_workspace::draw_workspace(self, ui);
        ui_modals::draw_modals(self, &ctx);
        ui_history::draw_history(self, &ctx);
        ui_history::draw_diff(self, &ctx);

        // Worker threads only push events into the channel; this ~12 fps tick is
        // what pulls them onto the screen while a scan is in flight.
        if self.running {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }
    }

    // Last point at which the settings can still be written; the viewport is
    // already gone when the process exits.
    fn on_exit(&mut self) {
        self.persist();
    }
}

/// Window icon, baked into the binary. 256x256 RGBA PNG with alpha corners;
/// a malformed asset panics at startup rather than shipping without an icon.
fn app_icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(&include_bytes!("../assets/icon.png")[..])
        .expect("assets/icon.png is a valid 256x256 RGBA PNG")
}

fn main() -> eframe::Result<()> {
    let settings = nmapi::settings::load();
    let dark = settings.theme != "light";
    // The translation tables read a process-global atomic on every call, so it has
    // to be armed before the first frame draws.
    crate::i18n::set_language(&settings.language);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(settings.window_size)
            .with_min_inner_size([TD.window_min_width, TD.window_min_height])
            .with_title(format!("{TOOL_NAME} v{TOOL_VERSION} — Ağ & Port Tarayıcı"))
            .with_icon(app_icon()),
        ..Default::default()
    };

    eframe::run_native(
        TOOL_NAME,
        options,
        Box::new(move |cc| {
            crate::i18n::set_language(&settings.language);
            beau::install_with_accent(&cc.egui_ctx, crate::theme::ACCENT);
            beau::set_preference(
                &cc.egui_ctx,
                if dark {
                    egui::ThemePreference::Dark
                } else {
                    egui::ThemePreference::Light
                },
            );
            Ok(Box::new(App::new(cc, settings)))
        }),
    )
}
