use egui::{Color32, CornerRadius, Stroke, Visuals};

pub const BG_MAIN: Color32 = Color32::from_rgb(0x12, 0x15, 0x1C);
pub const BG_CARD: Color32 = Color32::from_rgb(0x1A, 0x1F, 0x2B);
pub const BG_CARD_ALT: Color32 = Color32::from_rgb(0x21, 0x27, 0x36);
pub const BORDER: Color32 = Color32::from_rgb(0x2A, 0x32, 0x44);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xE8, 0xEC, 0xF4);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x8E, 0x99, 0xB0);

pub const COLOR_OK: Color32 = Color32::from_rgb(0x3D, 0xC9, 0x85);
pub const COLOR_WARN: Color32 = Color32::from_rgb(0xF0, 0xB4, 0x4A);
pub const COLOR_DANGER: Color32 = Color32::from_rgb(0xE6, 0x5C, 0x5C);
pub const COLOR_INFO: Color32 = Color32::from_rgb(0x5B, 0x9C, 0xF6);
pub const COLOR_DRIFT: Color32 = Color32::from_rgb(0xF5, 0x8B, 0x3D);
pub const COLOR_UNBLOCKABLE: Color32 = Color32::from_rgb(0x7C, 0x86, 0x9A);

pub fn apply_dark_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.window_fill = BG_MAIN;
    visuals.panel_fill = BG_MAIN;
    visuals.extreme_bg_color = Color32::from_rgb(0x0D, 0x10, 0x16);
    visuals.faint_bg_color = BG_CARD;
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = BG_CARD_ALT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(4);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x2B, 0x34, 0x48);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, COLOR_INFO);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(4);
    visuals.widgets.active.bg_fill = Color32::from_rgb(0x32, 0x3E, 0x57);
    visuals.widgets.active.corner_radius = CornerRadius::same(4);
    visuals.selection.bg_fill = Color32::from_rgb(0x26, 0x4F, 0x78);
    visuals.selection.stroke = Stroke::new(1.0_f32, COLOR_INFO);
    ctx.set_visuals(visuals);
}

pub fn ping_color(rtt_ms: u32, is_cached: bool) -> Color32 {
    let base = if rtt_ms < 50 {
        COLOR_OK
    } else if rtt_ms < 100 {
        COLOR_WARN
    } else {
        COLOR_DANGER
    };
    if is_cached {
        Color32::from_rgba_unmultiplied(base.r(), base.g(), base.b(), 150)
    } else {
        base
    }
}
