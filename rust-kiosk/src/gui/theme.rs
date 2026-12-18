//! Visual theme and reusable UI primitives for the Shred Print kiosk GUI.
//!
//! Matches the counter-tool palette and typography in `SHREDPRINT_KIOSK_GUI_SPEC.md` §4:
//! light paper background, white bordered cards, ink black primary controls, one magenta
//! accent strictly for "happening now", zero gradients, zero shadows, and embedded
//! Atkinson Hyperlegible fonts so similar glyphs (`8/B`, `2/Z`, `5/S`) stay distinct.

use egui::{
    pos2, vec2, Align, Color32, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily,
    FontId, Frame, Layout, Margin, Rect, Response, RichText, Sense, Shadow, Stroke, StrokeKind,
    TextStyle, Theme, Ui, Visuals, WidgetInfo, WidgetType,
};

pub const PAPER: Color32 = Color32::from_rgb(0xF5, 0xF4, 0xF0);
pub const CARD: Color32 = Color32::from_rgb(0xFF, 0xFF, 0xFF);
pub const LINE: Color32 = Color32::from_rgb(0xD9, 0xD6, 0xCC);
pub const INK: Color32 = Color32::from_rgb(0x14, 0x16, 0x19);
pub const INK2: Color32 = Color32::from_rgb(0x55, 0x58, 0x5F);
pub const MAG: Color32 = Color32::from_rgb(0xC8, 0x10, 0x6E);
pub const MAG_BG: Color32 = Color32::from_rgb(0xFA, 0xE6, 0xF0);
pub const OK: Color32 = Color32::from_rgb(0x17, 0x66, 0x3A);
pub const OK_BG: Color32 = Color32::from_rgb(0xE8, 0xF3, 0xEC);
pub const WARN: Color32 = Color32::from_rgb(0x9A, 0x5B, 0x00);
pub const WARN_BG: Color32 = Color32::from_rgb(0xFD, 0xF3, 0xE3);
pub const BAD: Color32 = Color32::from_rgb(0xB4, 0x23, 0x18);
pub const BAD_BG: Color32 = Color32::from_rgb(0xFD, 0xEC, 0xEA);
pub const WIPED_BG: Color32 = Color32::from_rgb(0xEC, 0xEB, 0xE5);

const PRIMARY_HOVER: Color32 = Color32::from_rgb(0x28, 0x2B, 0x30);
const PRIMARY_ACTIVE: Color32 = Color32::from_rgb(0x00, 0x00, 0x00);
const PRIMARY_KEY_BORDER: Color32 = Color32::from_rgb(0x6D, 0x71, 0x78);
const PRIMARY_KEY_TEXT: Color32 = Color32::from_rgb(0xE8, 0xE7, 0xE2);

const BUTTON_HEIGHT: f32 = 56.0;
const CARD_RADIUS: u8 = 6;
const CHIP_RADIUS: u8 = 4;

/// State of an item in an operator progress or wipe checklist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    Done,
    Pending,
    Inactive,
    Warning,
}

/// Installs embedded Atkinson Hyperlegible fonts, light visuals, spacing, and text styles.
///
/// Call once during `eframe` creation.
pub fn install(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert(
        "ui".to_owned(),
        FontData::from_static(include_bytes!(
            "../../assets/fonts/AtkinsonHyperlegibleNext-Regular.ttf"
        ))
        .into(),
    );
    fonts.font_data.insert(
        "mono".to_owned(),
        FontData::from_static(include_bytes!(
            "../../assets/fonts/AtkinsonHyperlegibleMono-SemiBold.ttf"
        ))
        .into(),
    );
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "ui".to_owned());
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, "mono".to_owned());
    ctx.set_fonts(fonts);

    let mut v = Visuals::light();
    v.panel_fill = PAPER;
    v.window_fill = CARD;
    v.extreme_bg_color = CARD;
    v.faint_bg_color = PAPER;
    v.override_text_color = Some(INK);
    v.selection.bg_fill = MAG.gamma_multiply(0.25);
    v.selection.stroke = Stroke::new(2.0, MAG);

    v.widgets.noninteractive.bg_fill = CARD;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, INK);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(CHIP_RADIUS);

    v.widgets.inactive.bg_fill = CARD;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, LINE);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, INK);
    v.widgets.inactive.corner_radius = CornerRadius::same(CHIP_RADIUS);

    v.widgets.hovered.bg_fill = PAPER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, INK2);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, INK);
    v.widgets.hovered.corner_radius = CornerRadius::same(CHIP_RADIUS);

    v.widgets.active.bg_fill = WIPED_BG;
    v.widgets.active.bg_stroke = Stroke::new(2.0, INK);
    v.widgets.active.fg_stroke = Stroke::new(1.0, INK);
    v.widgets.active.corner_radius = CornerRadius::same(CHIP_RADIUS);

    v.widgets.open.bg_fill = CARD;
    v.widgets.open.bg_stroke = Stroke::new(1.0, INK2);
    v.widgets.open.fg_stroke = Stroke::new(1.0, INK);
    v.widgets.open.corner_radius = CornerRadius::same(CHIP_RADIUS);

    v.window_corner_radius = CornerRadius::same(CARD_RADIUS);
    v.window_shadow = Shadow::NONE;
    v.popup_shadow = Shadow::NONE;

    ctx.set_theme(Theme::Light);
    ctx.set_visuals_of(Theme::Light, v);

    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = vec2(8.0, 8.0);
        s.spacing.button_padding = vec2(20.0, 14.0);
        s.text_styles
            .insert(TextStyle::Heading, FontId::proportional(34.0));
        s.text_styles
            .insert(TextStyle::Body, FontId::proportional(18.0));
        s.text_styles
            .insert(TextStyle::Button, FontId::proportional(19.0));
        s.text_styles
            .insert(TextStyle::Small, FontId::proportional(14.0));
        s.text_styles
            .insert(TextStyle::Monospace, FontId::monospace(17.0));
    });
}

/// Standard white content card with 1 px border, 6 px radius, and 24x28 px padding.
pub fn card_frame() -> Frame {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::symmetric(28, 24))
        .shadow(Shadow::NONE)
}

/// Error or soft-warning card frame (use [`paint_left_accent_bar`] on the inner rect for the 5 px left bar).
pub fn error_card_frame(is_soft_warning: bool) -> Frame {
    let (bg, border) = if is_soft_warning {
        (WARN_BG, WARN.gamma_multiply(0.45))
    } else {
        (BAD_BG, BAD.gamma_multiply(0.45))
    };
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::symmetric(28, 24))
        .shadow(Shadow::NONE)
}

/// Draws a solid vertical accent bar along the left edge of `rect` (e.g. 5 px red/amber error border).
pub fn paint_left_accent_bar(ui: &Ui, rect: Rect, color: Color32, width: f32) {
    let bar_max_x = (rect.min.x + width.max(0.0)).min(rect.max.x);
    let bar_rect = Rect::from_min_max(rect.min, pos2(bar_max_x, rect.max.y));
    ui.painter().rect_filled(
        bar_rect,
        CornerRadius {
            nw: CARD_RADIUS,
            sw: CARD_RADIUS,
            ne: 0,
            se: 0,
        },
        color,
    );
}

/// Ink-black primary action button (56 px tall) with optional outlined mono key badge.
pub fn primary_button(
    ui: &mut Ui,
    label: &str,
    key_hint: Option<&str>,
    enabled: bool,
) -> Response {
    action_button(ui, label, key_hint, enabled, true)
}

/// White bordered secondary action button (56 px tall) with optional outlined mono key badge.
pub fn secondary_button(
    ui: &mut Ui,
    label: &str,
    key_hint: Option<&str>,
    enabled: bool,
) -> Response {
    action_button(ui, label, key_hint, enabled, false)
}

fn action_button(
    ui: &mut Ui,
    label: &str,
    key_hint: Option<&str>,
    enabled: bool,
    is_primary: bool,
) -> Response {
    let pad_left = 24.0;
    let pad_right = if key_hint.is_some() { 20.0 } else { 24.0 };
    let hint_gap = 12.0;
    let badge_pad_x = 8.0;
    let badge_height = 26.0;

    let label_font = FontId::proportional(19.0);
    let hint_font = FontId::monospace(14.0);

    let label_measure = ui
        .painter()
        .layout_no_wrap(label.to_owned(), label_font.clone(), INK);
    let hint_measure =
        key_hint.map(|h| ui.painter().layout_no_wrap(h.to_owned(), hint_font.clone(), INK));

    let badge_width = hint_measure
        .as_ref()
        .map_or(0.0, |g| g.size().x + badge_pad_x * 2.0);
    let content_width = label_measure.size().x
        + if key_hint.is_some() {
            hint_gap + badge_width
        } else {
            0.0
        };
    let desired = vec2(pad_left + content_width + pad_right, BUTTON_HEIGHT);

    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired, sense);
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, enabled, label));

    if enabled && response.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }

    if ui.is_rect_visible(rect) {
        let (fill, border, fg, badge_border, badge_fg) = match (is_primary, enabled) {
            (true, true) => {
                let bg = if response.is_pointer_button_down_on() {
                    PRIMARY_ACTIVE
                } else if response.hovered() {
                    PRIMARY_HOVER
                } else {
                    INK
                };
                (
                    bg,
                    Stroke::NONE,
                    Color32::WHITE,
                    Stroke::new(1.0, PRIMARY_KEY_BORDER),
                    PRIMARY_KEY_TEXT,
                )
            }
            (true, false) => (
                LINE,
                Stroke::NONE,
                INK2,
                Stroke::new(1.0, INK2.gamma_multiply(0.45)),
                INK2,
            ),
            (false, true) => {
                let bg = if response.is_pointer_button_down_on() {
                    WIPED_BG
                } else if response.hovered() {
                    PAPER
                } else {
                    CARD
                };
                let stroke = if response.is_pointer_button_down_on() {
                    Stroke::new(1.5, INK)
                } else if response.hovered() {
                    Stroke::new(1.0, INK2)
                } else {
                    Stroke::new(1.0, LINE)
                };
                (bg, stroke, INK, Stroke::new(1.0, LINE), INK2)
            }
            (false, false) => (
                PAPER,
                Stroke::new(1.0, LINE),
                INK2,
                Stroke::new(1.0, LINE),
                INK2,
            ),
        };

        let painter = ui.painter();
        let radius = CornerRadius::same(CHIP_RADIUS);
        painter.rect_filled(rect, radius, fill);
        if border.width > 0.0 {
            painter.rect_stroke(rect, radius, border, StrokeKind::Inside);
        }
        if enabled && response.has_focus() {
            painter.rect_stroke(
                rect.expand(2.0),
                CornerRadius::same(CHIP_RADIUS + 2),
                Stroke::new(2.0, MAG),
                StrokeKind::Outside,
            );
        }

        let label_galley = painter.layout_no_wrap(label.to_owned(), label_font, fg);
        let label_pos = pos2(
            rect.min.x + pad_left,
            rect.center().y - label_galley.size().y * 0.5,
        );
        let label_right = label_pos.x + label_galley.size().x;
        painter.galley(label_pos, label_galley, fg);

        if let Some(hint) = key_hint {
            let hint_galley = painter.layout_no_wrap(hint.to_owned(), hint_font, badge_fg);
            let badge_x = label_right + hint_gap;
            let badge_y = rect.center().y - badge_height * 0.5;
            let badge_rect = Rect::from_min_size(
                pos2(badge_x, badge_y),
                vec2(hint_galley.size().x + badge_pad_x * 2.0, badge_height),
            );
            painter.rect_stroke(
                badge_rect,
                CornerRadius::same(3),
                badge_border,
                StrokeKind::Inside,
            );
            let hint_pos = pos2(
                badge_rect.center().x - hint_galley.size().x * 0.5,
                badge_rect.center().y - hint_galley.size().y * 0.5,
            );
            painter.galley(hint_pos, hint_galley, badge_fg);
        }
    }

    response
}

/// Top-bar status chip: 1 px border, 4 px radius, 5x10 px padding, 8 px dot + 15 px text.
pub fn status_chip(ui: &mut Ui, dot_color: Color32, text: &str) {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(CornerRadius::same(CHIP_RADIUS))
        .inner_margin(Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let (dot_rect, _) = ui.allocate_exact_size(vec2(8.0, 8.0), Sense::hover());
                ui.painter().circle_filled(dot_rect.center(), 4.0, dot_color);
                ui.label(
                    RichText::new(text)
                        .font(FontId::proportional(15.0))
                        .color(INK),
                );
            });
        });
}

/// Small rounded semantic tag pill (14 px semibold text on a light tinted background).
pub fn tag_pill(ui: &mut Ui, text: &str, fg: Color32, bg: Color32) {
    Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(CHIP_RADIUS))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .font(FontId::proportional(14.0))
                    .strong()
                    .color(fg),
            );
        });
}

/// Checklist row with vector-drawn status indicator (no emoji characters).
pub fn checklist_row(ui: &mut Ui, state: CheckState, label: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        let (icon_rect, _) = ui.allocate_exact_size(vec2(22.0, 22.0), Sense::hover());
        let center = icon_rect.center();
        let radius = 10.0;
        let painter = ui.painter();

        let text = match state {
            CheckState::Done => {
                painter.circle_filled(center, radius, INK);
                let check = Stroke::new(2.0, Color32::WHITE);
                let p1 = pos2(center.x - 4.2, center.y + 0.3);
                let p2 = pos2(center.x - 1.1, center.y + 3.4);
                let p3 = pos2(center.x + 4.4, center.y - 3.1);
                painter.line_segment([p1, p2], check);
                painter.line_segment([p2, p3], check);
                RichText::new(label)
                    .font(FontId::proportional(16.0))
                    .color(INK)
            }
            CheckState::Pending => {
                painter.circle_stroke(center, radius - 1.0, Stroke::new(2.0, MAG));
                RichText::new(label)
                    .font(FontId::proportional(16.0))
                    .strong()
                    .color(MAG)
            }
            CheckState::Inactive => {
                painter.circle_stroke(center, radius - 1.0, Stroke::new(1.5, LINE));
                RichText::new(label)
                    .font(FontId::proportional(16.0))
                    .color(INK2)
            }
            CheckState::Warning => {
                painter.circle_filled(center, radius, WARN_BG);
                painter.circle_stroke(center, radius - 0.75, Stroke::new(1.5, WARN));
                painter.line_segment(
                    [pos2(center.x, center.y - 4.5), pos2(center.x, center.y + 1.0)],
                    Stroke::new(2.0, WARN),
                );
                painter.circle_filled(pos2(center.x, center.y + 4.3), 1.3, WARN);
                RichText::new(label)
                    .font(FontId::proportional(16.0))
                    .strong()
                    .color(WARN)
            }
        };

        ui.label(text);
    });
}

/// Key/value metadata row with secondary key on the left and colored value on the right.
pub fn kv_row(ui: &mut Ui, key: &str, value: &str, value_color: Color32) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(key)
                .font(FontId::proportional(15.0))
                .color(INK2),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new(value)
                    .font(FontId::proportional(16.0))
                    .strong()
                    .color(value_color),
            );
        });
    });
}

/// Draws the geometric Shred Print brand mark: black top block, thin magenta slot line,
/// and 5 vertical black shredded strips below.
pub fn draw_shredder_icon(ui: &mut Ui, size: f32) {
    let side = size.max(12.0);
    let (rect, _) = ui.allocate_exact_size(vec2(side, side), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }

    let painter = ui.painter();
    let head_height = side * 0.48;
    let gap = (side * 0.08).max(1.5);
    let head_rect = Rect::from_min_size(rect.min, vec2(side, head_height));
    painter.rect_filled(head_rect, CornerRadius::same(2), INK);

    let line_y = head_rect.min.y + head_height * 0.62;
    let line_thickness = (side * 0.09).max(1.5);
    painter.line_segment(
        [pos2(head_rect.min.x, line_y), pos2(head_rect.max.x, line_y)],
        Stroke::new(line_thickness, MAG),
    );

    let strip_count = 5;
    let strip_gap = (side * 0.075).max(1.2);
    let strip_width = (side - strip_gap * (strip_count - 1) as f32) / strip_count as f32;
    let strips_top = head_rect.max.y + gap;
    let strips_height = (rect.max.y - strips_top).max(2.0);

    for i in 0..strip_count {
        let x = rect.min.x + i as f32 * (strip_width + strip_gap);
        let strip_rect = Rect::from_min_size(pos2(x, strips_top), vec2(strip_width, strips_height));
        painter.rect_filled(strip_rect, CornerRadius::ZERO, INK);
    }
}

/// Formats a byte count into a short human-readable string (e.g. `49412` -> `"48.3 KB"`).
pub fn format_bytes_human(bytes: usize) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;

    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MIB {
        format!("{:.1} KB", bytes as f64 / KIB)
    } else if (bytes as f64) < GIB {
        format!("{:.1} MB", bytes as f64 / MIB)
    } else {
        format!("{:.1} GB", bytes as f64 / GIB)
    }
}

/// Formats a byte count with thousands separators (e.g. `49412` -> `"49,412"`).
pub fn format_bytes_commas(bytes: usize) -> String {
    let digits = bytes.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, ch) in digits.chars().enumerate() {
        let remaining = digits.len() - idx;
        if idx > 0 && remaining % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_bytes_human_matches_expected_units() {
        assert_eq!(format_bytes_human(0), "0 B");
        assert_eq!(format_bytes_human(512), "512 B");
        assert_eq!(format_bytes_human(1023), "1023 B");
        assert_eq!(format_bytes_human(49_412), "48.3 KB");
        assert_eq!(format_bytes_human(1_500_000), "1.4 MB");
    }

    #[test]
    fn format_bytes_commas_inserts_separators() {
        assert_eq!(format_bytes_commas(0), "0");
        assert_eq!(format_bytes_commas(999), "999");
        assert_eq!(format_bytes_commas(1_000), "1,000");
        assert_eq!(format_bytes_commas(49_412), "49,412");
        assert_eq!(format_bytes_commas(1_234_567), "1,234,567");
    }
}
