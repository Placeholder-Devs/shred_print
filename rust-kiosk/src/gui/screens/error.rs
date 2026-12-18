//! Screen 2.7 — Single centered error / soft-warning card.
//!
//! Renders an operator-facing [`ErrorView`] (already redacted via `redact_sensitive`),
//! an explicit warning whenever the single print was consumed, an honest checklist of
//! what was wiped, and one primary next-step button bound to `Enter`.

use egui::{pos2, vec2, Align, FontId, Label, Layout, Rect, RichText, UiBuilder};

use crate::gui::errors::{ErrorAction, ErrorView};
use crate::gui::theme::{self, CheckState};

const MAX_CARD_WIDTH: f32 = 760.0;
const ACCENT_BAR_WIDTH: f32 = 5.0;

/// UI state for the shared Error / Warning screen.
#[derive(Debug, Clone)]
pub struct ErrorScreenState {
    pub view: ErrorView,
    pub key_wiped: bool,
    pub doc_downloaded: bool,
    pub buffer_wiped: bool,
}

/// Renders the centered error card and returns `Some(action)` when the operator clicks
/// the primary button or presses `Enter`.
pub fn show(ui: &mut egui::Ui, state: &ErrorScreenState) -> Option<ErrorAction> {
    let enter_pressed = ui.input(|i| i.key_pressed(egui::Key::Enter));
    let mut triggered = if enter_pressed {
        Some(state.view.action)
    } else {
        None
    };

    let avail = ui.available_rect_before_wrap();
    let card_w = avail.width().min(MAX_CARD_WIDTH).max(320.0);
    let left_x = avail.min.x + ((avail.width() - card_w) * 0.5).max(0.0);
    let top_y = avail.min.y + 32.0;
    let card_bounds = Rect::from_min_size(
        pos2(left_x, top_y),
        vec2(card_w, (avail.max.y - top_y).max(160.0)),
    );

    let accent_color = if state.view.is_soft_warning {
        theme::WARN
    } else {
        theme::BAD
    };

    let mut card_ui = ui.new_child(
        UiBuilder::new()
            .id_salt("error_center_card")
            .max_rect(card_bounds)
            .layout(Layout::top_down(Align::Min)),
    );

    let frame_resp = theme::error_card_frame(state.view.is_soft_warning).show(&mut card_ui, |ui| {
        ui.set_width(ui.available_width());

        ui.horizontal(|ui| {
            // Keep content clear of the 5 px left accent bar.
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.set_width(ui.available_width());

                ui.add(
                    Label::new(
                        RichText::new(&state.view.headline)
                            .font(FontId::proportional(29.0))
                            .strong()
                            .color(theme::INK),
                    )
                    .wrap(),
                );

                ui.add_space(10.0);
                ui.add(
                    Label::new(
                        RichText::new(&state.view.instruction)
                            .font(FontId::proportional(17.0))
                            .color(theme::INK2),
                    )
                    .wrap(),
                );

                if state.view.print_used_up {
                    ui.add_space(14.0);
                    ui.add(
                        Label::new(
                            RichText::new(
                                "This code is now used up: ask the customer for a new pass.",
                            )
                            .font(FontId::proportional(16.0))
                            .strong()
                            .color(accent_color),
                        )
                        .wrap(),
                    );
                }

                ui.add_space(14.0);
                ui.add(
                    Label::new(
                        RichText::new(&state.view.technical_detail)
                            .font(FontId::monospace(14.0))
                            .color(theme::INK2),
                    )
                    .wrap(),
                );

                ui.add_space(20.0);

                if state.key_wiped {
                    theme::checklist_row(ui, CheckState::Done, "Kiosk key wiped");
                } else {
                    theme::checklist_row(ui, CheckState::Inactive, "No kiosk key was created");
                }

                ui.add_space(8.0);
                if state.doc_downloaded {
                    if state.buffer_wiped {
                        theme::checklist_row(ui, CheckState::Done, "Document buffer wiped");
                    } else {
                        theme::checklist_row(
                            ui,
                            CheckState::Warning,
                            "Document buffer wipe not confirmed",
                        );
                    }
                } else {
                    theme::checklist_row(ui, CheckState::Inactive, "No document was downloaded");
                }

                ui.add_space(24.0);
                if theme::primary_button(ui, state.view.next_step_label, Some("Enter"), true)
                    .clicked()
                {
                    triggered = Some(state.view.action);
                }
            });
        });
    });

    theme::paint_left_accent_bar(
        ui,
        frame_resp.response.rect,
        accent_color,
        ACCENT_BAR_WIDTH,
    );

    ui.advance_cursor_after_rect(frame_resp.response.rect);
    triggered
}
