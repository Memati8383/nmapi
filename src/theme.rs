//! Custom design system: a flat, high-contrast palette in two polarities plus
//! the single token table for spacing, type and sizing.
//! Constraint: no literal pixel value may appear in update/view code; a missing size becomes a token here.

use eframe::egui::Color32;

/// Colour set for one polarity, resolved per frame from the active `beau` theme.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub dark: bool,
    pub bg: Color32,
    pub panel: Color32,
    pub surface: Color32,
    pub surface_hover: Color32,
    pub surface_active: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub text: Color32,
    pub text_muted: Color32,
    pub text_faint: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub on_accent: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
    pub selection: Color32,
}

/// Design tokens. Every pixel value the UI layer uses lives here.
/// Values are absolute pixels at 1.0 zoom; egui does not rescale them on hi-dpi.
pub struct DesignTokens {
    // Type scale
    pub font_display: f32,
    pub font_title: f32,
    pub font_heading: f32,
    pub font_metric: f32,
    pub font_brand: f32,
    pub font_body: f32,
    pub font_caption: f32,
    pub font_overline: f32,
    pub font_mono: f32,
    // Spacing
    pub space_1: f32,
    pub space_2: f32,
    pub space_3: f32,
    pub space_4: f32,
    pub space_5: f32,
    pub space_6: f32,
    pub space_8: f32,
    // Layout
    pub row_height: f32,
    pub header_height: f32,
    pub topbar_height: f32,
    pub statusbar_height: f32,
    pub sidebar_width: f32,
    pub inspector_width: f32,
    pub radius: u8,
    pub radius_sm: u8,
    // The port map reserves a taller block than the track it paints so the tick
    // labels can sit below the track without clipping.
    pub map_height: f32,
    pub map_track: f32,
    pub search_width: f32,
    pub palette_width: f32,
    pub modal_width: f32,
    pub window_min_width: f32,
    pub window_min_height: f32,
    pub card_padding: i8,
    // Welcome / composition
    pub welcome_max_width: f32,
    pub welcome_top_pad: f32,
    pub welcome_content_height: f32,
    pub kpi_min_width: f32,
    pub port_input_width: f32,
    pub compact_field_width: f32,
    pub brand_dot: f32,
    pub brand_dot_radius: f32,
    pub brand_dot_inner: f32,
    // Panel bounds
    pub sidebar_min_width: f32,
    pub sidebar_max_width: f32,
    pub inspector_min_width: f32,
    pub inspector_max_width: f32,
    // Vertical room kept clear at the bottom of the sidebar scroll area, so the
    // reset/clear footer never scrolls out of reach.
    pub sidebar_footer_reserve: f32,
    // Overlays
    pub palette_max_height: f32,
    pub history_max_height: f32,
    pub diff_max_height: f32,
    // Subtracted from the modal width for the inner content column, so the content
    // cannot push the window wider than the caller asked for.
    pub modal_inset: f32,
    pub progress_height: f32,
    // Micro geometry
    pub port_map_inset: f32,
    pub cell_pad: f32,
    pub header_pad: f32,
    pub kbd_pad_x: f32,
    pub kbd_pad_y: f32,
    pub radius_xs: u8,
    // Width held back from the welcome target input for the ports field and the
    // start button, which are laid out to its right in the same row.
    pub command_reserve: f32,
    pub port_map_label_offset: f32,
    pub tab_inset: f32,
    pub tab_underline_height: f32,
    pub status_dot: f32,
    pub status_dot_radius: f32,
    pub icon_size: f32,
    pub sidebar_min_scroll_height: f32,
    // Port map
    pub port_map_marker_inset: f32,
    pub port_map_marker_near_inset: f32,
    // Horizontal distance, in pixels, within which a pointer counts as hovering a
    // port marker: the markers are 2px lines and are unhittable otherwise.
    pub port_map_hit_tolerance: f32,
    pub port_map_stroke: f32,
    pub port_map_stroke_active: f32,
}

/// Fallback brand accent for code with no `Ui` in hand to resolve the live palette from.
pub const ACCENT: Color32 = Color32::from_rgb(0x4c, 0x8d, 0xff);

/// Semantic status colours, kept separate from the accent so a blue scan
/// never masquerades as a successful or failing result.
pub fn status_colors(dark: bool) -> (Color32, Color32) {
    if dark {
        (
            Color32::from_rgb(0x3f, 0xb9, 0x50),
            Color32::from_rgb(0xd2, 0x99, 0x22),
        )
    } else {
        (
            Color32::from_rgb(0x16, 0x7a, 0x3a),
            Color32::from_rgb(0x9a, 0x67, 0x08),
        )
    }
}

/// The one token instance every screen reads from; hardcoded sizes stay out of the UI layer.
pub const TD: DesignTokens = DesignTokens {
    font_display: 26.0,
    font_title: 19.0,
    font_heading: 15.0,
    font_metric: 20.0,
    font_brand: 15.0,
    font_body: 13.0,
    font_caption: 11.5,
    font_overline: 10.5,
    font_mono: 12.5,
    space_1: 4.0,
    space_2: 6.0,
    space_3: 8.0,
    space_4: 10.0,
    space_5: 12.0,
    space_6: 16.0,
    space_8: 28.0,
    row_height: 34.0,
    header_height: 32.0,
    topbar_height: 46.0,
    statusbar_height: 26.0,
    sidebar_width: 288.0,
    inspector_width: 320.0,
    radius: 8,
    radius_sm: 6,
    map_height: 68.0,
    map_track: 46.0,
    search_width: 230.0,
    palette_width: 520.0,
    modal_width: 560.0,
    window_min_width: 900.0,
    window_min_height: 640.0,
    card_padding: 12,
    welcome_max_width: 880.0,
    welcome_top_pad: 24.0,
    welcome_content_height: 520.0,
    kpi_min_width: 148.0,
    port_input_width: 220.0,
    compact_field_width: 96.0,
    brand_dot: 22.0,
    brand_dot_radius: 11.0,
    brand_dot_inner: 4.0,
    sidebar_min_width: 250.0,
    sidebar_max_width: 360.0,
    inspector_min_width: 260.0,
    inspector_max_width: 430.0,
    sidebar_footer_reserve: 92.0,
    palette_max_height: 320.0,
    history_max_height: 340.0,
    diff_max_height: 360.0,
    modal_inset: 20.0,
    progress_height: 3.0,
    port_map_inset: 10.0,
    cell_pad: 8.0,
    header_pad: 6.0,
    kbd_pad_x: 6.0,
    kbd_pad_y: 2.0,
    radius_xs: 4,
    command_reserve: 170.0,
    port_map_label_offset: 13.0,
    tab_inset: 8.0,
    tab_underline_height: 2.0,
    status_dot: 8.0,
    status_dot_radius: 4.0,
    icon_size: 16.0,
    sidebar_min_scroll_height: 160.0,
    port_map_marker_inset: 7.0,
    port_map_marker_near_inset: 4.0,
    port_map_hit_tolerance: 5.0,
    port_map_stroke: 2.0,
    port_map_stroke_active: 3.0,
};
