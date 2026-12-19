//! Operator settings screen for the Shred Print kiosk GUI (spec §2.8).
//!
//! Security invariants:
//! - Settings here map strictly to [`GuiConfig`] (`kiosk.json`).
//! - Never stores or accepts passwords, tokens, keys, session IDs, or pickup codes.
//! - Demo mode is always labelled honestly when enabled (loopback test printer allowed,
//!   screen-capture exclusion off; virtual PDF/XPS printers remain blocked).

use egui::{
    pos2, vec2, Align, Align2, Color32, CornerRadius, CursorIcon, FontId, Frame, Key, Label,
    Layout, Margin, Response, RichText, Role, Sense, Stroke, StrokeKind, TextEdit, Ui, WidgetInfo,
};

use crate::gui::config::{sanitize_text_size, GuiConfig};
use crate::gui::theme::{
    card_frame, paint_left_accent_bar, primary_button, secondary_button, CARD, INK, INK2, LINE,
    MAG, PAPER, WARN, WARN_BG, WIPED_BG,
};

const MAX_CARD_WIDTH: f32 = 680.0;
const FIELD_HEIGHT: f32 = 50.0;
const SIZE_BTN_WIDTH: f32 = 88.0;
const SIZE_BTN_HEIGHT: f32 = 42.0;
const SWITCH_WIDTH: f32 = 46.0;
const SWITCH_HEIGHT: f32 = 26.0;
const PRINTER_BTN_RESERVE: f32 = 216.0;
const TEXT_SIZE_OPTIONS: [u16; 3] = [100, 125, 150];

/// Sanitized settings payload emitted when the operator saves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsUpdate {
    pub shop_name: String,
    pub text_size_pct: u16,
    pub motion_enabled: bool,
    pub demo_mode: bool,
}

/// Editable UI state for the Settings screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsState {
    pub shop_name: String,
    pub text_size_pct: u16,
    pub motion_enabled: bool,
    pub demo_mode: bool,
    pub printer_summary: String,
}

impl SettingsState {
    /// Initializes editable screen state from the loaded [`GuiConfig`] and a read-only printer label.
    pub fn from_config(cfg: &GuiConfig, printer_summary: String) -> Self {
        Self {
            shop_name: cfg.shop_name.clone(),
            text_size_pct: sanitize_text_size(cfg.text_size_pct),
            motion_enabled: cfg.motion_enabled,
            demo_mode: cfg.demo_mode,
            printer_summary,
        }
    }

    /// Produces a sanitized [`SettingsUpdate`], trimming `shop_name` (falling back to the default
    /// shop name when empty) and clamping `text_size_pct` to `100`, `125`, or `150`.
    pub fn to_update(&self) -> SettingsUpdate {
        let trimmed = self.shop_name.trim();
        let shop_name = if trimmed.is_empty() {
            GuiConfig::default().shop_name
        } else {
            trimmed.to_owned()
        };
        SettingsUpdate {
            shop_name,
            text_size_pct: sanitize_text_size(self.text_size_pct),
            motion_enabled: self.motion_enabled,
            demo_mode: self.demo_mode,
        }
    }
}

/// Action emitted by [`show`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsAction {
    None,
    Save(SettingsUpdate),
    OpenPrinterSetup,
    Back,
}

fn input_frame(focused: bool) -> Frame {
    let stroke = if focused {
        Stroke::new(2.0, INK)
    } else {
        Stroke::new(1.0, LINE)
    };
    Frame::new()
        .fill(CARD)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(14, 12))
}

fn section_divider(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::ZERO, LINE);
}

fn text_size_button(ui: &mut Ui, label: &str, selected: bool) -> Response {
    let (rect, response) =
        ui.allocate_exact_size(vec2(SIZE_BTN_WIDTH, SIZE_BTN_HEIGHT), Sense::click());
    response.widget_info(|| WidgetInfo::labeled(Role::Button, true, label));

    if response.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }

    if ui.is_rect_visible(rect) {
        let (fill, stroke, fg) = if selected {
            (INK, Stroke::NONE, Color32::WHITE)
        } else if response.is_pointer_button_down_on() {
            (WIPED_BG, Stroke::new(1.5, INK), INK)
        } else if response.hovered() {
            (PAPER, Stroke::new(1.0, INK2), INK)
        } else {
            (CARD, Stroke::new(1.0, LINE), INK)
        };

        let painter = ui.painter();
        let radius = CornerRadius::same(4);
        painter.rect_filled(rect, radius, fill);
        if stroke.width > 0.0 {
            painter.rect_stroke(rect, radius, stroke, StrokeKind::Inside);
        }
        if response.has_focus() {
            painter.rect_stroke(
                rect.expand(2.0),
                CornerRadius::same(6),
                Stroke::new(2.0, MAG),
                StrokeKind::Outside,
            );
        }

        let galley = painter.layout_no_wrap(label.to_owned(), FontId::monospace(16.0), fg);
        let text_pos = pos2(
            rect.center().x - galley.size().x * 0.5,
            rect.center().y - galley.size().y * 0.5,
        );
        painter.galley(text_pos, galley, fg);
    }

    response
}

fn toggle_row(ui: &mut Ui, label: &str, value: &mut bool) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        let (switch_rect, switch_resp) =
            ui.allocate_exact_size(vec2(SWITCH_WIDTH, SWITCH_HEIGHT), Sense::click());
        switch_resp.widget_info(|| WidgetInfo::labeled(Role::Button, true, label));

        let label_resp = ui.add(
            Label::new(
                RichText::new(label)
                    .font(FontId::proportional(16.0))
                    .color(INK),
            )
            .wrap()
            .sense(Sense::click()),
        );

        let hovered = switch_resp.hovered() || label_resp.hovered();
        if hovered {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        if switch_resp.clicked() || label_resp.clicked() {
            *value = !*value;
        }

        if ui.is_rect_visible(switch_rect) {
            let painter = ui.painter();
            let radius = CornerRadius::same(13);
            let (track_fill, track_stroke, knob_fill, knob_x) = if *value {
                (
                    INK,
                    Stroke::NONE,
                    Color32::WHITE,
                    switch_rect.max.x - 13.0,
                )
            } else {
                (
                    if hovered { WIPED_BG } else { PAPER },
                    Stroke::new(1.5, INK2),
                    INK2,
                    switch_rect.min.x + 13.0,
                )
            };

            painter.rect_filled(switch_rect, radius, track_fill);
            if track_stroke.width > 0.0 {
                painter.rect_stroke(switch_rect, radius, track_stroke, StrokeKind::Inside);
            }
            if switch_resp.has_focus() {
                painter.rect_stroke(
                    switch_rect.expand(2.0),
                    CornerRadius::same(15),
                    Stroke::new(2.0, MAG),
                    StrokeKind::Outside,
                );
            }
            painter.circle_filled(pos2(knob_x, switch_rect.center().y), 9.0, knob_fill);
        }
    });
}

fn demo_mode_notice(ui: &mut Ui) {
    let resp = Frame::new()
        .fill(WARN_BG)
        .stroke(Stroke::new(1.0, WARN.gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(14, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add_space(4.0);
                ui.add(
                    Label::new(
                        RichText::new(
                            "Demo mode is on: local loopback test printer allowed and screenshot \
                             blocking is off. PDF/XPS printers stay blocked.",
                        )
                        .font(FontId::proportional(14.0))
                        .color(WARN),
                    )
                    .wrap(),
                );
            });
        });
    paint_left_accent_bar(ui, resp.response.rect, WARN, 4.0);
}

/// Renders the centered Settings card and returns any operator action.
pub fn show(ui: &mut Ui, state: &mut SettingsState) -> SettingsAction {
    let mut action = SettingsAction::None;

    let enter_pressed = ui.input(|i| i.key_pressed(Key::Enter));
    let esc_pressed = ui.input(|i| i.key_pressed(Key::Escape));
    let focused_before = ui.memory(|m| m.focused());

    let avail_w = ui.available_width();
    let avail_h = ui.available_height();
    let card_w = avail_w.clamp(320.0, MAX_CARD_WIDTH);
    let side_pad = ((avail_w - card_w) * 0.5).max(0.0);
    let top_pad = ((avail_h - 520.0) * 0.35).clamp(0.0, 44.0);

    ui.add_space(top_pad);

    let mut enter_in_shop = false;

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.add_space(side_pad);

        ui.allocate_ui_with_layout(
            vec2(card_w, 0.0),
            Layout::top_down(Align::Min),
            |ui| {
                card_frame().show(ui, |ui| {
                    let inner_w = (card_w - 58.0).max(200.0);
                    ui.set_width(inner_w);
                    ui.spacing_mut().item_spacing.y = 0.0;

                    ui.label(
                        RichText::new("Settings")
                            .font(FontId::proportional(34.0))
                            .strong()
                            .color(INK),
                    );
                    ui.add_space(4.0);
                    ui.add(
                        Label::new(
                            RichText::new(
                                "Saved locally to kiosk.json. Never stores passwords, tokens, or \
                                 pickup codes.",
                            )
                            .font(FontId::proportional(15.0))
                            .color(INK2),
                        )
                        .wrap(),
                    );

                    ui.add_space(16.0);
                    ui.label(
                        RichText::new("Shop name")
                            .font(FontId::proportional(15.0))
                            .strong()
                            .color(INK),
                    );
                    ui.add_space(6.0);

                    let shop_id = ui.make_persistent_id("shredprint_settings_shop_name");
                    let shop_focused = ui.memory(|m| m.has_focus(shop_id));
                    let default_shop = GuiConfig::default().shop_name;

                    let shop_resp = ui.add(
                        TextEdit::singleline(&mut state.shop_name)
                            .id(shop_id)
                            .font(FontId::proportional(18.0))
                            .text_color(INK)
                            .hint_text(default_shop)
                            .desired_width(f32::INFINITY)
                            .min_size(vec2(inner_w, FIELD_HEIGHT))
                            .align(Align2::LEFT_CENTER)
                            .frame(input_frame(shop_focused)),
                    );
                    enter_in_shop = shop_resp.lost_focus() && enter_pressed;

                    ui.add_space(20.0);
                    section_divider(ui);
                    ui.add_space(20.0);

                    // Printer row (read-only summary + button to open Screen 2.2)
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        let summary_w = (inner_w - PRINTER_BTN_RESERVE).max(160.0);
                        ui.allocate_ui_with_layout(
                            vec2(summary_w, 0.0),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.spacing_mut().item_spacing.y = 4.0;
                                ui.label(
                                    RichText::new("Printer")
                                        .font(FontId::proportional(15.0))
                                        .strong()
                                        .color(INK),
                                );
                                let (summary_text, summary_color) =
                                    if state.printer_summary.trim().is_empty() {
                                        ("No printer selected yet", WARN)
                                    } else {
                                        (state.printer_summary.as_str(), INK2)
                                    };
                                ui.add(
                                    Label::new(
                                        RichText::new(summary_text)
                                            .font(FontId::proportional(15.0))
                                            .color(summary_color),
                                    )
                                    .wrap(),
                                );
                            },
                        );

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if secondary_button(ui, "Change printer", None, true).clicked() {
                                action = SettingsAction::OpenPrinterSetup;
                            }
                        });
                    });

                    ui.add_space(20.0);
                    section_divider(ui);
                    ui.add_space(20.0);

                    // Text size selector
                    let current_size = sanitize_text_size(state.text_size_pct);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        ui.label(
                            RichText::new("Text size")
                                .font(FontId::proportional(15.0))
                                .strong()
                                .color(INK),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            for pct in TEXT_SIZE_OPTIONS.into_iter().rev() {
                                let label = format!("{pct}%");
                                let selected = current_size == pct;
                                if text_size_button(ui, &label, selected).clicked() {
                                    state.text_size_pct = pct;
                                }
                            }
                        });
                    });

                    ui.add_space(20.0);
                    section_divider(ui);
                    ui.add_space(20.0);

                    toggle_row(
                        ui,
                        "Animations (countdown bar & wipe reveal)",
                        &mut state.motion_enabled,
                    );
                    ui.add_space(10.0);
                    toggle_row(
                        ui,
                        "Demo mode (local test printer, 125% text, capture exclusion off)",
                        &mut state.demo_mode,
                    );

                    if state.demo_mode {
                        ui.add_space(8.0);
                        demo_mode_notice(ui);
                    }

                    ui.add_space(24.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        ui.spacing_mut().item_spacing.y = 10.0;
                        if primary_button(ui, "Save settings", Some("Enter"), true).clicked() {
                            action = SettingsAction::Save(state.to_update());
                        }
                        if secondary_button(ui, "Back", Some("Esc"), true).clicked() {
                            action = SettingsAction::Back;
                        }
                    });
                });
            },
        );
    });

    if action == SettingsAction::None {
        if esc_pressed {
            action = SettingsAction::Back;
        } else if enter_pressed && (enter_in_shop || focused_before.is_none()) {
            action = SettingsAction::Save(state.to_update());
        }
    }

    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_config_copies_fields_and_sanitizes_text_size() {
        let cfg = GuiConfig {
            shop_name: "Counter 2 · Metro Xerox".to_owned(),
            printer_uri: "ipp://192.168.1.50/ipp/print".to_owned(),
            pinned_printer_cert_sha256: None,
            text_size_pct: 140,
            motion_enabled: false,
            demo_mode: true,
        };

        let state =
            SettingsState::from_config(&cfg, "HP LaserJet · Direct RAM-only IPP".to_owned());

        assert_eq!(state.shop_name, "Counter 2 · Metro Xerox");
        assert_eq!(state.text_size_pct, 150);
        assert!(!state.motion_enabled);
        assert!(state.demo_mode);
        assert_eq!(state.printer_summary, "HP LaserJet · Direct RAM-only IPP");
    }

    #[test]
    fn to_update_trims_shop_name_falls_back_when_empty_and_sanitizes_text_size() {
        let empty = SettingsState {
            shop_name: "   \t  ".to_owned(),
            text_size_pct: 80,
            motion_enabled: true,
            demo_mode: false,
            printer_summary: String::new(),
        };
        assert_eq!(
            empty.to_update(),
            SettingsUpdate {
                shop_name: GuiConfig::default().shop_name,
                text_size_pct: 100,
                motion_enabled: true,
                demo_mode: false,
            }
        );

        let trimmed = SettingsState {
            shop_name: "  Counter 3 · Campus Print  ".to_owned(),
            text_size_pct: 120,
            motion_enabled: false,
            demo_mode: true,
            printer_summary: "Brother HL-L2350DW".to_owned(),
        };
        assert_eq!(
            trimmed.to_update(),
            SettingsUpdate {
                shop_name: "Counter 3 · Campus Print".to_owned(),
                text_size_pct: 125,
                motion_enabled: false,
                demo_mode: true,
            }
        );
    }
}
