//! Screen 2.5 — Blind Print screen.
//!
//! SECURITY INVARIANT (Blind Print):
//! Document content and raw bytes are NEVER displayed here. The 16×6 memory grid
//! renders solid `theme::INK` blocks only. Pinning tags reflect real OS telemetry.

use egui::{pos2, vec2, Align, CornerRadius, FontId, Label, Layout, Rect, RichText, Sense, UiBuilder};

use crate::gui::theme::{self, CheckState};
use crate::types::PreWipeView;

const CARD_GAP: f32 = 28.0;
const LEFT_RATIO: f32 = 1.55;
const GRID_COLS: usize = 16;
const GRID_ROWS: usize = 6;
const CELL_GAP: f32 = 4.0;
const CELL_HEIGHT: f32 = 36.0;

/// UI state for the Blind Print screen.
#[derive(Debug, Clone)]
pub struct PrintingState {
    pub view: PreWipeView,
    pub page_estimate: Option<usize>,
    pub color_mode_label: Option<String>,
    pub duplex_label: Option<String>,
}

/// Converts MIME format strings into short operator-facing labels.
fn friendly_format(mime: &str) -> &str {
    match mime.trim() {
        "application/pdf" => "PDF",
        "image/pwg-raster" => "PWG raster",
        "image/urf" => "Apple Raster",
        "application/octet-stream" | "" => "Unknown",
        other => other,
    }
}

/// Renders the Blind Print screen (no actions; printing cannot be cancelled once sent).
pub fn show(ui: &mut egui::Ui, state: &PrintingState) {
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
            .id_salt("printing_left_card")
            .max_rect(left_rect)
            .layout(Layout::top_down(Align::Min)),
    );
    let left_used = theme::card_frame()
        .show(&mut left_ui, |ui| {
            ui.set_width(ui.available_width());

            ui.add(
                Label::new(
                    RichText::new("Printing 1 copy")
                        .font(FontId::proportional(30.0))
                        .strong()
                        .color(theme::INK),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            ui.add(
                Label::new(
                    RichText::new(
                        "The document is only in locked memory. Its content is never shown here.",
                    )
                    .font(FontId::proportional(17.0))
                    .color(theme::INK2),
                )
                .wrap(),
            );

            ui.add_space(24.0);

            // Solid ink-black redacted 16×6 grid (never draws bytes or text).
            let grid_w = ui.available_width().max(240.0);
            let cell_w =
                ((grid_w - CELL_GAP * (GRID_COLS - 1) as f32) / GRID_COLS as f32).max(10.0);
            let grid_h = CELL_HEIGHT * GRID_ROWS as f32 + CELL_GAP * (GRID_ROWS - 1) as f32;
            let (grid_rect, _) = ui.allocate_exact_size(vec2(grid_w, grid_h), Sense::hover());

            if ui.is_rect_visible(grid_rect) {
                let painter = ui.painter();
                let cell_radius = CornerRadius::same(2);
                for row in 0..GRID_ROWS {
                    let y = grid_rect.min.y + row as f32 * (CELL_HEIGHT + CELL_GAP);
                    for col in 0..GRID_COLS {
                        let x = grid_rect.min.x + col as f32 * (cell_w + CELL_GAP);
                        let cell_rect = Rect::from_min_size(pos2(x, y), vec2(cell_w, CELL_HEIGHT));
                        painter.rect_filled(cell_rect, cell_radius, theme::INK);
                    }
                }
            }

            ui.add_space(16.0);

            let meta_line = format!(
                "{} · {} bytes",
                state.view.buffer_addr_hex,
                theme::format_bytes_commas(state.view.byte_len)
            );
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(meta_line)
                        .font(FontId::monospace(14.0))
                        .color(theme::INK2),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if state.view.buffer_pinned {
                        theme::tag_pill(ui, "Buffer pinned", theme::OK, theme::OK_BG);
                    } else {
                        theme::tag_pill(ui, "Buffer not pinned", theme::WARN, theme::WARN_BG);
                    }
                    if state.view.key_pinned {
                        theme::tag_pill(ui, "Key pinned", theme::OK, theme::OK_BG);
                    } else {
                        theme::tag_pill(ui, "Key not pinned", theme::WARN, theme::WARN_BG);
                    }
                });
            });
        })
        .response
        .rect;

    let mut right_ui = ui.new_child(
        UiBuilder::new()
            .id_salt("printing_right_card")
            .max_rect(right_rect)
            .layout(Layout::top_down(Align::Min)),
    );
    let right_used = theme::card_frame()
        .show(&mut right_ui, |ui| {
            ui.set_width(ui.available_width());

            ui.label(
                RichText::new("Job")
                    .font(FontId::proportional(15.0))
                    .color(theme::INK2),
            );
            ui.add_space(12.0);

            theme::kv_row(
                ui,
                "Format",
                friendly_format(&state.view.document_format),
                theme::INK,
            );
            ui.add_space(8.0);
            theme::kv_row(
                ui,
                "Size",
                &theme::format_bytes_human(state.view.byte_len),
                theme::INK,
            );
            ui.add_space(8.0);
            let pages_text = match state.page_estimate {
                Some(n) if n > 0 => format!("about {n}"),
                _ => "unknown".to_string(),
            };
            theme::kv_row(ui, "Pages", &pages_text, theme::INK);
            ui.add_space(8.0);
            theme::kv_row(ui, "Copies", "1 (locked)", theme::INK);

            if let Some(ref color) = state.color_mode_label {
                ui.add_space(8.0);
                theme::kv_row(ui, "Color", color, theme::INK);
            }
            if let Some(ref duplex) = state.duplex_label {
                ui.add_space(8.0);
                theme::kv_row(ui, "Two-sided", duplex, theme::INK);
            }

            ui.add_space(18.0);
            let (sep_rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
            ui.painter().rect_filled(sep_rect, CornerRadius::ZERO, theme::LINE);
            ui.add_space(18.0);

            theme::checklist_row(ui, CheckState::Done, "Customer approved");
            ui.add_space(8.0);
            theme::checklist_row(ui, CheckState::Done, "Downloaded encrypted file");
            ui.add_space(8.0);
            theme::checklist_row(ui, CheckState::Done, "Decrypted in locked memory");
            ui.add_space(8.0);
            theme::checklist_row(ui, CheckState::Pending, "Sending to printer…");

            ui.add_space(18.0);
            ui.add(
                Label::new(
                    RichText::new(format!(
                        "{} · {}",
                        state.view.printer_name,
                        state.view.printer_class.as_wire_str()
                    ))
                    .font(FontId::proportional(14.0))
                    .color(theme::INK2),
                )
                .wrap(),
            );
        })
        .response
        .rect;

    ui.advance_cursor_after_rect(left_used.union(right_used));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn friendly_format_maps_known_mimes() {
        assert_eq!(friendly_format("application/pdf"), "PDF");
        assert_eq!(friendly_format("image/pwg-raster"), "PWG raster");
        assert_eq!(friendly_format(""), "Unknown");
        assert_eq!(friendly_format("application/octet-stream"), "Unknown");
        assert_eq!(friendly_format("image/jpeg"), "image/jpeg");
    }
}
