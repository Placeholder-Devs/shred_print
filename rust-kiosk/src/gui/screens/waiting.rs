//! Screen 2.4 — Waiting for customer approval (and post-approval download/decrypt transition).
//!
//! Displays the shrinking approval countdown, honest `key_pinned` status from the real
//! X25519 keypair, and a Cancel button (bound to `Esc`) that disables once pickup commits.

use std::time::{Duration, Instant};

use egui::{
    pos2, vec2, Align, CornerRadius, FontId, Label, Layout, Rect, RichText, Sense, UiBuilder,
};

use crate::gui::theme::{self, CheckState};

const CARD_GAP: f32 = 28.0;
const LEFT_RATIO: f32 = 1.55;
const REPAINT_INTERVAL: Duration = Duration::from_millis(250);
const PROGRESS_HEIGHT: f32 = 10.0;

/// UI state for the Waiting / Preparing screen.
#[derive(Debug, Clone)]
pub struct WaitingState {
    pub formatted_code: String,
    pub started_at: Instant,
    pub timeout: Duration,
    pub paired: bool,
    pub pubkey_sent: bool,
    pub key_pinned: bool,
    pub sas_code: Option<String>,
    pub approved: bool,
    pub key_relayed: bool,
    pub picked_up: bool,
    pub downloaded_bytes: Option<usize>,
    pub cancelling: bool,
}

/// Operator action emitted by [`show`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitingAction {
    None,
    Cancel,
}

/// Computes remaining wait time clamped to zero.
fn remaining_duration(elapsed: Duration, timeout: Duration) -> Duration {
    timeout.saturating_sub(elapsed)
}

/// Formats a remaining duration as `M:SS`, rounding partial seconds up so `0:00`
/// only appears once time has actually run out.
fn format_countdown(remaining: Duration) -> String {
    let total_secs = remaining
        .as_secs()
        .saturating_add(u64::from(remaining.subsec_nanos() > 0));
    format!("{}:{:02}", total_secs / 60, total_secs % 60)
}

/// Computes the shrinking progress bar fraction in `0.0..=1.0`.
fn progress_fraction(remaining: Duration, timeout: Duration) -> f32 {
    if timeout.is_zero() {
        return 0.0;
    }
    (remaining.as_secs_f32() / timeout.as_secs_f32()).clamp(0.0, 1.0)
}

/// Renders the Waiting for Approval screen and returns any operator action.
pub fn show(ui: &mut egui::Ui, state: &WaitingState) -> WaitingAction {
    ui.ctx().request_repaint_after(REPAINT_INTERVAL);

    let cancel_allowed = !state.picked_up && !state.cancelling;
    let esc_pressed = cancel_allowed && ui.input(|i| i.key_pressed(egui::Key::Escape));
    let mut action = if esc_pressed {
        WaitingAction::Cancel
    } else {
        WaitingAction::None
    };

    let elapsed = state.started_at.elapsed();
    let remaining = remaining_duration(elapsed, state.timeout);
    let countdown_text = format_countdown(remaining);
    let fraction = progress_fraction(remaining, state.timeout);

    let avail = ui.available_rect_before_wrap();
    let usable_w = (avail.width() - CARD_GAP).max(400.0);
    let left_w = usable_w * (LEFT_RATIO / (LEFT_RATIO + 1.0));
    let right_w = (usable_w - left_w).max(200.0);

    let left_rect = Rect::from_min_size(avail.min, vec2(left_w, avail.height()));
    let right_rect = Rect::from_min_size(
        pos2(avail.min.x + left_w + CARD_GAP, avail.min.y),
        vec2(right_w, avail.height()),
    );

    let mut left_ui = ui.new_child(
        UiBuilder::new()
            .id_salt("waiting_left_card")
            .max_rect(left_rect)
            .layout(Layout::top_down(Align::Min)),
    );
    let left_used = theme::card_frame()
        .show(&mut left_ui, |ui| {
            ui.set_width(ui.available_width());

            let (headline, sub) = if state.approved {
                (
                    "Customer approved — preparing print",
                    "Downloading encrypted file directly into locked memory.",
                )
            } else {
                (
                    "Waiting for the customer to approve on their phone",
                    "Ask them to tap Approve 1 Print. Nothing is downloaded until they do.",
                )
            };

            ui.add(
                Label::new(
                    RichText::new(headline)
                        .font(FontId::proportional(30.0))
                        .strong()
                        .color(theme::INK),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            ui.add(
                Label::new(
                    RichText::new(sub)
                        .font(FontId::proportional(17.0))
                        .color(theme::INK2),
                )
                .wrap(),
            );

            if let Some(ref sas) = state.sas_code {
                ui.add_space(18.0);
                egui::Frame::new()
                    .fill(theme::PAPER)
                    .stroke(egui::Stroke::new(1.5, theme::INK))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(egui::Margin::symmetric(16, 12))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!("Verify code on phone: {sas}"))
                                .font(FontId::monospace(22.0))
                                .strong()
                                .color(theme::INK),
                        );
                    });
            }

            ui.add_space(36.0);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 18.0;
                ui.label(
                    RichText::new(&countdown_text)
                        .font(FontId::monospace(96.0))
                        .strong()
                        .color(theme::INK),
                );
                let suffix = if state.approved {
                    "to prepare print"
                } else {
                    "left to approve"
                };
                ui.with_layout(Layout::left_to_right(Align::BOTTOM), |ui| {
                    ui.add_space(0.0);
                    ui.label(
                        RichText::new(suffix)
                            .font(FontId::proportional(18.0))
                            .color(theme::INK2),
                    );
                });
            });

            ui.add_space(20.0);

            // 10 px shrinking progress bar: LINE track, MAG fill.
            let bar_w = ui.available_width().max(80.0);
            let (bar_rect, _) = ui.allocate_exact_size(vec2(bar_w, PROGRESS_HEIGHT), Sense::hover());
            let radius = CornerRadius::same(5);
            let painter = ui.painter();
            painter.rect_filled(bar_rect, radius, theme::LINE);
            if fraction > 0.0 {
                let fill_w = (bar_rect.width() * fraction).max(PROGRESS_HEIGHT.min(bar_rect.width()));
                let fill_rect = Rect::from_min_size(bar_rect.min, vec2(fill_w, bar_rect.height()));
                painter.rect_filled(fill_rect, radius, theme::MAG);
            }

            ui.add_space(32.0);

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 16.0;
                ui.spacing_mut().item_spacing.y = 10.0;
                let cancel_resp =
                    theme::secondary_button(ui, "Cancel", Some("Esc"), cancel_allowed);
                if cancel_resp.clicked() && cancel_allowed {
                    action = WaitingAction::Cancel;
                }
                if state.cancelling {
                    ui.label(
                        RichText::new("Cancelling and wiping key…")
                            .font(FontId::proportional(15.0))
                            .color(theme::INK2),
                    );
                } else if state.picked_up {
                    ui.label(
                        RichText::new("Pickup started; print cannot be cancelled now.")
                            .font(FontId::proportional(15.0))
                            .color(theme::INK2),
                    );
                }
            });
        })
        .response
        .rect;

    let mut right_ui = ui.new_child(
        UiBuilder::new()
            .id_salt("waiting_right_card")
            .max_rect(right_rect)
            .layout(Layout::top_down(Align::Min)),
    );
    let right_used = theme::card_frame()
        .show(&mut right_ui, |ui| {
            ui.set_width(ui.available_width());

            ui.label(
                RichText::new("Code")
                    .font(FontId::proportional(15.0))
                    .color(theme::INK2),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(&state.formatted_code)
                    .font(FontId::monospace(30.0))
                    .strong()
                    .color(theme::INK),
            );

            ui.add_space(20.0);

            let paired_state = if state.paired {
                CheckState::Done
            } else {
                CheckState::Pending
            };
            theme::checklist_row(ui, paired_state, "Paired with customer's phone");

            ui.add_space(8.0);
            let key_state = if state.pubkey_sent {
                CheckState::Done
            } else if state.paired {
                CheckState::Pending
            } else {
                CheckState::Inactive
            };
            theme::checklist_row(ui, key_state, "One-time kiosk key made in locked memory");

            ui.add_space(8.0);
            let tier_state = if state.pubkey_sent {
                CheckState::Done
            } else {
                CheckState::Inactive
            };
            theme::checklist_row(ui, tier_state, "Printer tier sent to customer");

            ui.add_space(8.0);
            let approval_state = if state.approved {
                CheckState::Done
            } else if state.pubkey_sent {
                CheckState::Pending
            } else {
                CheckState::Inactive
            };
            theme::checklist_row(ui, approval_state, "Customer approval");

            if state.approved {
                ui.add_space(8.0);
                if let Some(bytes) = state.downloaded_bytes {
                    let label = format!(
                        "Downloaded encrypted file ({})",
                        theme::format_bytes_human(bytes)
                    );
                    theme::checklist_row(ui, CheckState::Done, &label);
                    ui.add_space(8.0);
                    theme::checklist_row(
                        ui,
                        CheckState::Pending,
                        "Decrypting in locked memory…",
                    );
                } else {
                    let dl_state = if state.picked_up || state.key_relayed {
                        CheckState::Pending
                    } else {
                        CheckState::Inactive
                    };
                    theme::checklist_row(ui, dl_state, "Downloaded encrypted file");
                    ui.add_space(8.0);
                    theme::checklist_row(ui, CheckState::Inactive, "Decrypting in locked memory");
                }
            }

            ui.add_space(22.0);

            if !state.pubkey_sent {
                ui.label(
                    RichText::new("Kiosk key pinned in RAM: checking…")
                        .font(FontId::proportional(14.0))
                        .color(theme::INK2),
                );
            } else if state.key_pinned {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.label(
                        RichText::new("Kiosk key pinned in RAM:")
                            .font(FontId::proportional(14.0))
                            .color(theme::INK2),
                    );
                    ui.label(
                        RichText::new("yes")
                            .font(FontId::proportional(14.0))
                            .strong()
                            .color(theme::OK),
                    );
                });
            } else {
                theme::tag_pill(
                    ui,
                    "Kiosk key pinned in RAM: no (OS limit)",
                    theme::WARN,
                    theme::WARN_BG,
                );
            }
        })
        .response
        .rect;

    ui.advance_cursor_after_rect(left_used.union(right_used));
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_countdown_rounds_partial_seconds_up() {
        assert_eq!(format_countdown(Duration::from_secs(70)), "1:10");
        assert_eq!(format_countdown(Duration::from_millis(69_100)), "1:10");
        assert_eq!(format_countdown(Duration::from_secs(48)), "0:48");
        assert_eq!(format_countdown(Duration::from_millis(100)), "0:01");
        assert_eq!(format_countdown(Duration::ZERO), "0:00");
    }

    #[test]
    fn remaining_and_progress_clamp_cleanly() {
        let timeout = Duration::from_secs(70);
        assert_eq!(remaining_duration(Duration::from_secs(80), timeout), Duration::ZERO);
        assert!((progress_fraction(Duration::from_secs(35), timeout) - 0.5).abs() < 1e-4);
        assert_eq!(progress_fraction(Duration::from_secs(10), Duration::ZERO), 0.0);
        assert_eq!(progress_fraction(Duration::from_secs(90), timeout), 1.0);
    }
}
