//! Small widget kit on top of plain egui. Every screen paints through these helpers so the look
//! stays consistent across tabs and modals.
//! Constraint: screens pass token values in, never literals; helpers here own the token lookups.

use eframe::egui::{
    self, Align2, Button, Color32, FontId, Frame, Margin, Response, RichText, Sense, Stroke, Ui,
};

use crate::theme::{status_colors, Palette, TD};

/// Bridges the external `beau` theme into the local palette shape. Success and warning are
/// resolved separately because `beau` has no semantic status slots of its own.
fn palette_from(t: &beau::Theme) -> Palette {
    let (success, warning) = status_colors(t.is_dark());
    Palette {
        dark: t.is_dark(),
        bg: t.colors.bg,
        panel: t.colors.surface_raised,
        surface: t.colors.surface_raised,
        surface_hover: t.colors.surface_hover,
        surface_active: t.colors.surface_active,
        border: t.colors.border,
        border_strong: t.colors.border_strong,
        text: t.colors.text,
        text_muted: t.colors.text_muted,
        text_faint: t.colors.text_subtle,
        accent: t.colors.accent,
        accent_hover: t.colors.accent_hover,
        on_accent: t.colors.text_on_accent,
        success,
        warning,
        danger: t.colors.danger,
        selection: t.colors.selection,
    }
}

/// Palette lookup is deliberately per-frame, not cached: the theme can flip polarity mid-session
/// and every widget must repaint with the new colours on the same frame.
pub fn pal_ctx(ctx: &egui::Context) -> Palette {
    let t = beau::theme(ctx);
    palette_from(&t)
}

/// Resolves the live palette through the `Ui`; cheap enough to call per widget.
pub fn pal(ui: &Ui) -> Palette {
    pal_ctx(ui.ctx())
}

pub fn primary(ui: &mut Ui, text: impl Into<String>) -> Response {
    let p = pal(ui);
    let btn = Button::new(
        RichText::new(text.into())
            .color(p.on_accent)
            .size(TD.font_body)
            .strong(),
    )
    .fill(p.accent)
    .stroke(Stroke::NONE)
    .corner_radius(TD.radius_sm);
    ui.add(btn)
}

pub fn secondary(ui: &mut Ui, text: impl Into<String>) -> Response {
    let p = pal(ui);
    let btn = Button::new(RichText::new(text.into()).color(p.text).size(TD.font_body))
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(TD.radius_sm);
    ui.add(btn)
}

pub fn ghost(ui: &mut Ui, text: impl Into<String>) -> Response {
    let p = pal(ui);
    let btn = Button::new(
        RichText::new(text.into())
            .color(p.text_muted)
            .size(TD.font_body),
    )
    .fill(Color32::TRANSPARENT)
    .stroke(Stroke::NONE)
    .corner_radius(TD.radius_sm);
    ui.add(btn)
}

pub fn danger(ui: &mut Ui, text: impl Into<String>) -> Response {
    let p = pal(ui);
    let btn = Button::new(
        RichText::new(text.into())
            .color(p.on_accent)
            .size(TD.font_body)
            .strong(),
    )
    .fill(p.danger)
    .stroke(Stroke::NONE)
    .corner_radius(TD.radius_sm);
    ui.add(btn)
}

/// A text input with the palette's own frame (not egui's default).
/// Returns the inner `TextEdit` response so callers can `request_focus()` it.
pub fn text_field(ui: &mut Ui, value: &mut String, hint: &str, width: f32) -> Response {
    let p = pal(ui);
    // The TextEdit's own frame is switched off below, so this Frame is the only border drawn.
    let frame = Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(TD.radius_sm)
        .inner_margin(Margin::symmetric(8, 5));
    frame
        .show(ui, |ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(value)
                    .hint_text(RichText::new(hint).color(p.text_faint))
                    .desired_width(width)
                    .frame(egui::Frame::NONE)
                    .text_color(p.text)
                    .font(FontId::proportional(TD.font_body)),
            );
            resp
        })
        .inner
}

pub fn checkbox(ui: &mut Ui, value: &mut bool, label: &str) -> Response {
    let p = pal(ui);
    ui.add(egui::Checkbox::new(
        value,
        RichText::new(label).color(p.text).size(TD.font_body),
    ))
}

pub fn badge(ui: &mut Ui, text: &str, color: Color32) -> Response {
    let p = pal(ui);
    // The tint is the caller's colour at low alpha, so the badge reads on both polarities.
    let frame = Frame::new()
        .fill(Color32::from_rgba_unmultiplied(
            color.r(),
            color.g(),
            color.b(),
            28,
        ))
        .stroke(Stroke::new(1.0, color))
        .corner_radius(TD.radius_sm)
        .inner_margin(Margin::symmetric(7, 2));
    let resp = frame
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .color(color)
                    .size(TD.font_caption)
                    .strong(),
            );
        })
        .response;
    let _ = p;
    resp
}

pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let p = pal(ui);
    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(TD.radius)
        .inner_margin(Margin::same(TD.card_padding))
        .show(ui, add)
        .inner
}

pub fn section_label(ui: &mut Ui, text: &str) {
    let p = pal(ui);
    ui.label(
        RichText::new(text)
            .color(p.text_faint)
            .size(TD.font_overline)
            .strong(),
    );
}

pub fn muted(ui: &mut Ui, text: &str) {
    let p = pal(ui);
    ui.label(
        RichText::new(text)
            .color(p.text_muted)
            .size(TD.font_caption),
    );
}

pub fn divider(ui: &mut Ui) {
    let p = pal(ui);
    // 1.0 is the hairline itself, not a layout size: it stays a literal on purpose.
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, p.border);
}

/// Tab strip button: accent underline + brighter text when active.
/// The underline is painted after the button allocates, so it overlays the button rect instead of
/// reserving extra height in the strip.
pub fn tab(ui: &mut Ui, label: &str, active: bool) -> Response {
    let p = pal(ui);
    let text_color = if active { p.text } else { p.text_muted };
    let btn = Button::new(RichText::new(label).color(text_color).size(TD.font_body))
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE)
        .corner_radius(TD.radius_sm);
    let resp = ui.add(btn);
    if active {
        let r = resp.rect;
        ui.painter().rect_filled(
            egui::Rect::from_min_max(
                egui::pos2(
                    r.left() + TD.tab_inset,
                    r.bottom() - TD.tab_underline_height,
                ),
                egui::pos2(r.right() - TD.tab_inset, r.bottom()),
            ),
            1.0,
            p.accent,
        );
    }
    resp
}

/// Centered modal window with a title bar and its own close button.
/// Sizing note: `default_width` and `min_width` are both set so the window cannot shrink below the
/// caller's width, and the content column is inset by one more token to keep the inner frame even.
#[allow(deprecated)]
pub fn modal(
    ctx: &egui::Context,
    id: &str,
    title: &str,
    open: &mut bool,
    width: f32,
    add: impl FnOnce(&mut Ui),
) {
    if !*open {
        return;
    }
    let p = pal_ctx(ctx);
    let mut inner_open = *open;
    egui::Window::new(
        RichText::new(title)
            .color(p.text)
            .size(TD.font_heading)
            .strong(),
    )
    .id(egui::Id::new(id))
    .collapsible(false)
    .resizable(false)
    .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
    .default_width(width)
    .min_width(width)
    .frame(
        Frame::new()
            .fill(p.panel)
            .stroke(Stroke::new(1.0, p.border_strong))
            .corner_radius(TD.radius)
            .inner_margin(Margin::same(TD.space_6 as i8)),
    )
    .open(&mut inner_open)
    .show(ctx, |ui| {
        ui.set_min_width(width - TD.modal_inset);
        add(ui);
    });
    // The close button writes to the local copy; propagate it back so the caller's flag survives.
    *open = inner_open;
}

pub fn empty_state(ui: &mut Ui, title: &str, hint: &str) {
    let p = pal(ui);
    ui.vertical_centered(|ui| {
        ui.add_space(TD.space_8);
        ui.label(
            RichText::new(title)
                .color(p.text_muted)
                .size(TD.font_heading),
        );
        ui.add_space(TD.space_2);
        ui.label(
            RichText::new(hint)
                .color(p.text_faint)
                .size(TD.font_caption),
        );
    });
}

/// Vertical spacing shim so screens don't sprinkle raw floats.
pub fn gap(ui: &mut Ui, px: f32) {
    ui.add_space(px);
}

/// Compact keycap for shortcut hints.
pub fn kbd(ui: &mut Ui, text: &str) {
    let p = pal(ui);
    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(TD.radius_xs)
        .inner_margin(Margin::symmetric(TD.kbd_pad_x as i8, TD.kbd_pad_y as i8))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .color(p.text_muted)
                    .size(TD.font_overline)
                    .monospace(),
            );
        });
}

/// Paint-only row highlight. Registers no interaction: the caller owns the row's `Response` and
/// its id, so hover and selection state are passed in rather than sensed here.
pub fn row_hover(ui: &Ui, rect: egui::Rect, selected: bool, hovered: bool) {
    let p = pal(ui);
    if selected {
        ui.painter().rect_filled(rect, TD.radius_sm, p.selection);
    } else if hovered {
        ui.painter()
            .rect_filled(rect, TD.radius_sm, p.surface_hover);
    }
}
