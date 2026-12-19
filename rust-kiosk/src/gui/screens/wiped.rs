//! Screen 2.6 — Wipe proof screen.
//!
//! Renders the real read-back bytes from [`WipeTelemetry::post_wipe_hex_sample`] as a
//! 16×6 hex grid, animating row by row from solid redacted ink blocks to the actual
//! read-back values. Never fakes `00` for missing sample bytes and never hard-codes
//! pinning or attestation status.

use std::time::{Duration, Instant};

use egui::{
    pos2, vec2, Align, Align2, CornerRadius, FontId, Label, Layout, Rect, RichText, Sense, Stroke,
    StrokeKind, UiBuilder,
};

use crate::gui::theme;
use crate::types::WipeTelemetry;

pub const AUTO_RETURN_SECS: u64 = 8;

const CARD_GAP: f32 = 28.0;
const LEFT_RATIO: f32 = 1.55;
const GRID_COLS: usize = 16;
const GRID_ROWS: usize = 6;
const GRID_CELLS: usize = GRID_COLS * GRID_ROWS;
const CELL_GAP: f32 = 4.0;
const CELL_HEIGHT: f32 = 36.0;
const REPAINT_INTERVAL: Duration = Duration::from_millis(50);

/// UI state for the Wiped proof screen.
#[derive(Debug, Clone)]
pub struct WipedState {
    pub telemetry: WipeTelemetry,
    pub attestation_sent: Option<bool>,
    /// `(encrypted, rendered_raster, printer_confirmed)` for the printed job, if known.
    pub printer_link: Option<(bool, bool, bool)>,
    pub wiped_at: Instant,
    pub anim_duration: Duration,
    pub motion_enabled: bool,
    pub pages_estimate: Option<usize>,
}

/// Operator action emitted by [`show`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WipedAction {
    None,
    NextCustomer,
}

/// Returns how many rows (`0..=6`) have revealed their real read-back hex values.
fn revealed_rows(elapsed: Duration, anim_duration: Duration, motion_enabled: bool) -> usize {
    if !motion_enabled || anim_duration.is_zero() || elapsed >= anim_duration {
        return GRID_ROWS;
    }
    let frac = (elapsed.as_secs_f32() / anim_duration.as_secs_f32()).clamp(0.0, 1.0);
    ((frac * GRID_ROWS as f32).floor() as usize).min(GRID_ROWS)
}

/// Renders the Wipe proof screen and returns [`WipedAction::NextCustomer`] on button
/// click, `Enter`, or when the 8-second auto-return countdown expires.
pub fn show(ui: &mut egui::Ui, state: &WipedState) -> WipedAction {
    let elapsed = state.wiped_at.elapsed();
    let auto_return = Duration::from_secs(AUTO_RETURN_SECS);
    let anim_active = state.motion_enabled && elapsed < state.anim_duration;
    let countdown_active = elapsed < auto_return;

    if anim_active || countdown_active {
        ui.ctx().request_repaint_after(REPAINT_INTERVAL);
    }

    let remaining = auto_return.saturating_sub(elapsed);
    let secs_left = remaining
        .as_secs()
        .saturating_add(u64::from(remaining.subsec_nanos() > 0));

    let enter_pressed = ui.input(|i| i.key_pressed(egui::Key::Enter));
    let mut action = if enter_pressed || elapsed >= auto_return {
        WipedAction::NextCustomer
    } else {
        WipedAction::None
    };

    let wipe_ok = state.telemetry.verified_zero && state.telemetry.non_zero_remaining == 0;
    let rows_shown = revealed_rows(elapsed, state.anim_duration, state.motion_enabled);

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
            .id_salt("wiped_left_card")
            .max_rect(left_rect)
            .layout(Layout::top_down(Align::Min)),
    );
    let left_used = theme::card_frame()
        .show(&mut left_ui, |ui| {
            ui.set_width(ui.available_width());

            let (headline, headline_color) = if wipe_ok {
                ("Memory wiped. Every byte read back as 00.", theme::INK)
            } else {
                ("Wipe check found non-zero bytes.", theme::BAD)
            };
            ui.add(
                Label::new(
                    RichText::new(headline)
                        .font(FontId::proportional(30.0))
                        .strong()
                        .color(headline_color),
                )
                .wrap(),
            );
            ui.add_space(8.0);

            let sub = match (wipe_ok, state.attestation_sent) {
                (true, Some(true)) => {
                    "Printed 1 copy. The customer's phone has the wipe report."
                }
                (true, Some(false)) => {
                    "Printed 1 copy. Could not send the wipe report to the customer's phone."
                }
                (true, None) => {
                    "Printed 1 copy. Sending the wipe report to the customer's phone…"
                }
                (false, Some(true)) => {
                    "Stop and report this kiosk. The wipe report was sent to the customer's phone."
                }
                (false, Some(false)) => {
                    "Stop and report this kiosk. Could not send the wipe report to the phone."
                }
                (false, None) => {
                    "Stop and report this kiosk. Sending the wipe report…"
                }
            };
            ui.add(
                Label::new(
                    RichText::new(sub)
                        .font(FontId::proportional(17.0))
                        .color(theme::INK2),
                )
                .wrap(),
            );

            ui.add_space(24.0);

            // 16×6 post-wipe hex grid revealing real read-back bytes row by row.
            let grid_w = ui.available_width().max(240.0);
            let cell_w =
                ((grid_w - CELL_GAP * (GRID_COLS - 1) as f32) / GRID_COLS as f32).max(10.0);
            let grid_h = CELL_HEIGHT * GRID_ROWS as f32 + CELL_GAP * (GRID_ROWS - 1) as f32;
            let (grid_rect, _) = ui.allocate_exact_size(vec2(grid_w, grid_h), Sense::hover());

            if ui.is_rect_visible(grid_rect) {
                let painter = ui.painter();
                let cell_radius = CornerRadius::same(2);
                let hex_font = FontId::monospace(17.0);
                let empty_font = FontId::monospace(15.0);

                for row in 0..GRID_ROWS {
                    let y = grid_rect.min.y + row as f32 * (CELL_HEIGHT + CELL_GAP);
                    for col in 0..GRID_COLS {
                        let x = grid_rect.min.x + col as f32 * (cell_w + CELL_GAP);
                        let cell_rect = Rect::from_min_size(pos2(x, y), vec2(cell_w, CELL_HEIGHT));
                        if row >= rows_shown {
                            painter.rect_filled(cell_rect, cell_radius, theme::INK);
                            continue;
                        }

                        let idx = row * GRID_COLS + col;
                        if let Some(&byte) = state.telemetry.post_wipe_hex_sample.get(idx) {
                            let label = format!("{byte:02X}");
                            if byte == 0 {
                                painter.rect_filled(cell_rect, cell_radius, theme::WIPED_BG);
                                painter.rect_stroke(
                                    cell_rect,
                                    cell_radius,
                                    Stroke::new(1.0, theme::LINE),
                                    StrokeKind::Inside,
                                );
                                painter.text(
                                    cell_rect.center(),
                                    Align2::CENTER_CENTER,
                                    label,
                                    hex_font.clone(),
                                    theme::INK,
                                );
                            } else {
                                painter.rect_filled(cell_rect, cell_radius, theme::BAD_BG);
                                painter.rect_stroke(
                                    cell_rect,
                                    cell_radius,
                                    Stroke::new(1.0, theme::BAD),
                                    StrokeKind::Inside,
                                );
                                painter.text(
                                    cell_rect.center(),
                                    Align2::CENTER_CENTER,
                                    label,
                                    hex_font.clone(),
                                    theme::BAD,
                                );
                            }
                        } else {
                            // Never fabricate `00` when the sample contains fewer than 96 bytes.
                            painter.rect_filled(cell_rect, cell_radius, theme::PAPER);
                            painter.rect_stroke(
                                cell_rect,
                                cell_radius,
                                Stroke::new(1.0, theme::LINE),
                                StrokeKind::Inside,
                            );
                            painter.text(
                                cell_rect.center(),
                                Align2::CENTER_CENTER,
                                "--",
                                empty_font.clone(),
                                theme::INK2,
                            );
                        }
                    }
                }
            }

            ui.add_space(16.0);

            let shown = state.telemetry.post_wipe_hex_sample.len().min(GRID_CELLS);
            let caption = format!(
                "{} · first {} of {} bytes shown",
                state.telemetry.buffer_addr_hex,
                shown,
                theme::format_bytes_commas(state.telemetry.wiped_bytes)
            );
            ui.add(
                Label::new(
                    RichText::new(caption)
                        .font(FontId::monospace(14.0))
                        .color(theme::INK2),
                )
                .wrap(),
            );
        })
        .response
        .rect;

    let mut right_ui = ui.new_child(
        UiBuilder::new()
            .id_salt("wiped_right_card")
            .max_rect(right_rect)
            .layout(Layout::top_down(Align::Min)),
    );
    let right_used = theme::card_frame()
        .show(&mut right_ui, |ui| {
            ui.set_width(ui.available_width());

            ui.label(
                RichText::new("Wipe report")
                    .font(FontId::proportional(15.0))
                    .color(theme::INK2),
            );
            ui.add_space(12.0);

            let wiped_text = format!(
                "{} bytes",
                theme::format_bytes_commas(state.telemetry.wiped_bytes)
            );
            theme::kv_row(ui, "Wiped", &wiped_text, theme::INK);

            ui.add_space(8.0);
            if wipe_ok {
                theme::kv_row(ui, "Read back", "all 0x00", theme::OK);
            } else {
                let bad_text = format!("{} non-zero", state.telemetry.non_zero_remaining);
                theme::kv_row(ui, "Read back", &bad_text, theme::BAD);
            }

            ui.add_space(8.0);
            if state.telemetry.key_pinned {
                theme::kv_row(ui, "Key pinned", "yes", theme::OK);
            } else {
                theme::kv_row(ui, "Key pinned", "no", theme::WARN);
            }

            ui.add_space(8.0);
            if state.telemetry.buffer_pinned {
                theme::kv_row(ui, "Buffer pinned", "yes", theme::OK);
            } else {
                theme::kv_row(ui, "Buffer pinned", "no", theme::WARN);
                ui.add_space(4.0);
                ui.add(
                    Label::new(
                        RichText::new(
                            "Buffer wasn't OS-locked (lock limit or permission); it was still wiped.",
                        )
                        .font(FontId::proportional(14.0))
                        .color(theme::WARN),
                    )
                    .wrap(),
                );
            }

            if let Some((encrypted, rendered, confirmed)) = state.printer_link {
                if encrypted {
                    theme::kv_row(ui, "Printer link", "encrypted (TLS)", theme::OK);
                } else {
                    theme::kv_row(ui, "Printer link", "not encrypted", theme::WARN);
                }
                if rendered {
                    theme::kv_row(ui, "Sent as", "page image (made in RAM)", theme::INK);
                }
                if confirmed {
                    theme::kv_row(ui, "Printer reply", "job accepted", theme::OK);
                } else {
                    theme::kv_row(ui, "Printer reply", "none (whole document sent)", theme::WARN);
                }
            }

            ui.add_space(8.0);
            match state.attestation_sent {
                Some(true) => theme::kv_row(ui, "Sent to phone", "yes", theme::OK),
                None => theme::kv_row(ui, "Sent to phone", "pending…", theme::INK2),
                Some(false) => theme::kv_row(ui, "Sent to phone", "no", theme::WARN),
            }

            ui.add_space(18.0);
            ui.add(
                Label::new(
                    RichText::new("Cloud copy is deleted by the server within seconds.")
                        .font(FontId::proportional(14.0))
                        .color(theme::INK2),
                )
                .wrap(),
            );

            ui.add_space(22.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 14.0;
                ui.spacing_mut().item_spacing.y = 8.0;
                if theme::primary_button(ui, "Next customer", Some("Enter"), true).clicked() {
                    action = WipedAction::NextCustomer;
                }
                ui.label(
                    RichText::new(format!("in {secs_left} s"))
                        .font(FontId::monospace(16.0))
                        .color(theme::INK2),
                );
            });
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
    fn revealed_rows_respects_motion_and_elapsed_time() {
        let dur = Duration::from_millis(600);
        assert_eq!(revealed_rows(Duration::ZERO, dur, false), GRID_ROWS);
        assert_eq!(revealed_rows(Duration::ZERO, Duration::ZERO, true), GRID_ROWS);
        assert_eq!(revealed_rows(Duration::ZERO, dur, true), 0);
        assert_eq!(revealed_rows(Duration::from_millis(300), dur, true), 3);
        assert_eq!(revealed_rows(Duration::from_millis(600), dur, true), GRID_ROWS);
        assert_eq!(revealed_rows(Duration::from_millis(900), dur, true), GRID_ROWS);
    }
}
