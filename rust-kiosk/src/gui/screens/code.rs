//! Pickup code entry screen for the Shred Print kiosk GUI (spec §2.3).
//!
//! Accepts paste of lowercase, spaced, hyphenated, or `ZT`-prefixed codes, enforces
//! the exact backend alphabet (`ABCDEFGHJKLMNPQRSTUVWXYZ23456789`), and keeps recent
//! job summaries strictly in memory.

use std::time::{Duration, Instant};

use egui::{
    pos2, vec2, Align, Align2, Color32, CornerRadius, CursorIcon, FontId, Frame, Label, Margin,
    Rect, RichText, Sense, Shape, Stroke, StrokeKind, TextEdit, Ui, UiBuilder,
};

use crate::gui::theme::{card_frame, primary_button, BAD, BAD_BG, CARD, INK, INK2, LINE, MAG, OK, PAPER};

/// Exact pickup-code alphabet matching `backend/api_fn` (`_CODE_ALPHABET`).
pub const CODE_ALPHABET: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Number of operator-entered characters after the fixed `ZT` prefix.
pub const CODE_LEN: usize = 6;

const CARD_GAP: f32 = 28.0;
const LEFT_RATIO: f32 = 1.55;
const RIGHT_RATIO: f32 = 1.0;

const BASE_BOX_W: f32 = 74.0;
const BASE_BOX_H: f32 = 96.0;
const BASE_GAP: f32 = 8.0;
const BASE_GROUP_EXTRA_GAP: f32 = 14.0;
const BASE_FONT_SIZE: f32 = 54.0;
const TOTAL_BOXES: usize = 8;
const MAX_RECENT_JOBS: usize = 5;
const HINT_FLASH_MILLIS: u64 = 1_500;

/// In-memory summary of a job run during this kiosk session (never persisted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentJob {
    pub time_label: String,
    pub detail: String,
    pub result_label: String,
    pub is_ok: bool,
}

/// UI state for the pickup code entry screen.
pub struct CodeEntryState {
    pub chars: String,
    pub hint_flash_until: Option<Instant>,
    pub last_rejected: Option<char>,
    pub needs_focus: bool,
}

impl Default for CodeEntryState {
    fn default() -> Self {
        Self {
            chars: String::new(),
            hint_flash_until: None,
            last_rejected: None,
            needs_focus: true,
        }
    }
}

impl CodeEntryState {
    /// Sanitizes raw typed or pasted input and updates `self.chars`.
    ///
    /// Returns `true` if `self.chars` changed. When any disallowed character is seen,
    /// records it in `last_rejected` and flashes the alphabet hint for ~1.5 s.
    pub fn apply_input(&mut self, raw: &str) -> bool {
        let (cleaned, rejected) = clean_code_input(raw);
        let changed = self.chars != cleaned;
        self.chars = cleaned;
        if let Some(ch) = rejected {
            self.last_rejected = Some(ch);
            self.hint_flash_until = Some(Instant::now() + Duration::from_millis(HINT_FLASH_MILLIS));
        }
        changed
    }

    /// Returns the unspaced wire pickup code, e.g. `"ZT9K2M4P"`.
    pub fn full_code(&self) -> String {
        format!("ZT{}", self.chars)
    }

    /// Returns the grouped display code with `_` placeholders for empty slots,
    /// e.g. `"ZT 9K2 M4P"` or `"ZT 9K_ ___"`.
    pub fn formatted_code(&self) -> String {
        let mut slots = ['_'; CODE_LEN];
        for (idx, ch) in self.chars.chars().take(CODE_LEN).enumerate() {
            slots[idx] = ch;
        }
        format!(
            "ZT {}{}{} {}{}{}",
            slots[0], slots[1], slots[2], slots[3], slots[4], slots[5]
        )
    }

    /// Clears the entered code and schedules focus to return to the input.
    pub fn clear(&mut self) {
        self.chars.clear();
        self.hint_flash_until = None;
        self.last_rejected = None;
        self.needs_focus = true;
    }
}

/// Cleans raw pickup-code input:
/// - uppercases ASCII characters,
/// - strips ASCII whitespace and `-`,
/// - strips a leading `"ZT"` only when the stripped length exceeds [`CODE_LEN`]
///   (so pasting `"ZT9K2M4P"` works while typing `Z` then `T` in a 6-char code is preserved),
/// - filters remaining characters to [`CODE_ALPHABET`], returning the first rejected char if any,
/// - truncates to [`CODE_LEN`] characters.
pub fn clean_code_input(raw: &str) -> (String, Option<char>) {
    let stripped: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    let body = if stripped.len() > CODE_LEN {
        stripped.strip_prefix("ZT").unwrap_or(&stripped)
    } else {
        &stripped
    };

    let mut cleaned = String::with_capacity(CODE_LEN);
    let mut first_rejected = None;

    for ch in body.chars() {
        if CODE_ALPHABET.contains(ch) {
            if cleaned.len() < CODE_LEN {
                cleaned.push(ch);
            }
        } else if first_rejected.is_none() {
            first_rejected = Some(ch);
        }
    }

    (cleaned, first_rejected)
}

/// Action emitted by [`show`].
pub enum CodeEntryAction {
    None,
    StartJob(String),
}

fn draw_dashed_rect(painter: &egui::Painter, rect: Rect, stroke: Stroke) {
    let tl = rect.left_top();
    let tr = rect.right_top();
    let br = rect.right_bottom();
    let bl = rect.left_bottom();
    let dash = 6.0;
    let gap = 4.0;

    painter.extend(Shape::dashed_line(&[tl, tr], stroke, dash, gap));
    painter.extend(Shape::dashed_line(&[tr, br], stroke, dash, gap));
    painter.extend(Shape::dashed_line(&[br, bl], stroke, dash, gap));
    painter.extend(Shape::dashed_line(&[bl, tl], stroke, dash, gap));
}

fn draw_divider(ui: &mut Ui, width: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(width, 1.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::ZERO, LINE);
}

fn snap_cursor_to_end(ctx: &egui::Context, id: egui::Id, char_len: usize) {
    if let Some(mut te_state) = egui::widgets::text_edit::TextEditState::load(ctx, id) {
        let end = egui::text::CCursor::new(char_len);
        te_state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::one(end)));
        te_state.store(ctx, id);
    }
}

/// Renders the two-card code entry home screen and returns any start-job action.
pub fn show(
    ui: &mut Ui,
    state: &mut CodeEntryState,
    recent_jobs: &[RecentJob],
    busy: bool,
) -> CodeEntryAction {
    let mut action = CodeEntryAction::None;

    let total_w = ui.available_width();
    let content_w = (total_w - CARD_GAP).max(320.0);
    let left_w = content_w * (LEFT_RATIO / (LEFT_RATIO + RIGHT_RATIO));
    let right_w = content_w - left_w;

    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = CARD_GAP;

        // Left card: fixed ZT + 6 editable code boxes.
        ui.allocate_ui_with_layout(
            vec2(left_w, 0.0),
            egui::Layout::top_down(Align::Min),
            |ui| {
                card_frame().show(ui, |ui| {
                    let inner_w = (left_w - 58.0).max(200.0);
                    ui.set_width(inner_w);
                    ui.spacing_mut().item_spacing.y = 0.0;

                    ui.add(
                        Label::new(
                            RichText::new("Enter the customer's pickup code")
                                .font(FontId::proportional(34.0))
                                .strong()
                                .color(INK),
                        )
                        .wrap(),
                    );
                    ui.add_space(6.0);
                    ui.add(
                        Label::new(
                            RichText::new("It's on their phone under 'Show code to the shop'.")
                                .font(FontId::proportional(17.0))
                                .color(INK2),
                        )
                        .wrap(),
                    );

                    ui.add_space(28.0);

                    // Compute responsive box sizing: exact 74x96 at 1366x768, scales down cleanly at 1280x720.
                    let base_total_w = BASE_BOX_W * TOTAL_BOXES as f32
                        + BASE_GAP * (TOTAL_BOXES - 1) as f32
                        + BASE_GROUP_EXTRA_GAP * 2.0;
                    let scale = (inner_w / base_total_w).min(1.0);
                    let box_w = BASE_BOX_W * scale;
                    let box_h = BASE_BOX_H * scale;
                    let gap = BASE_GAP * scale;
                    let group_extra = BASE_GROUP_EXTRA_GAP * scale;
                    let row_w = base_total_w * scale;
                    let box_font = FontId::monospace((BASE_FONT_SIZE * scale).max(28.0));

                    let (row_rect, row_resp) =
                        ui.allocate_exact_size(vec2(row_w, box_h), Sense::click());

                    let te_id = ui.make_persistent_id("shredprint_pickup_code_input");
                    let te_focused = ui.memory(|m| m.has_focus(te_id));

                    let typed_chars: Vec<char> = state.chars.chars().collect();
                    let active_slot = if !busy && typed_chars.len() < CODE_LEN {
                        Some(typed_chars.len())
                    } else {
                        None
                    };

                    let mut box_rects = Vec::with_capacity(TOTAL_BOXES);
                    let mut x = row_rect.min.x;
                    for i in 0..TOTAL_BOXES {
                        let rect = Rect::from_min_size(pos2(x, row_rect.min.y), vec2(box_w, box_h));
                        box_rects.push(rect);
                        x += box_w + gap;
                        if i == 1 || i == 4 {
                            x += group_extra;
                        }
                    }

                    let painter = ui.painter();
                    let radius = CornerRadius::same(6);

                    // Boxes 1-2: fixed "Z" "T" prefix with dashed border and paper fill.
                    let prefix = ['Z', 'T'];
                    for (i, ch) in prefix.iter().enumerate() {
                        let rect = box_rects[i];
                        painter.rect_filled(rect, radius, PAPER);
                        draw_dashed_rect(painter, rect.shrink(1.0), Stroke::new(2.0, LINE));
                        painter.text(
                            rect.center(),
                            Align2::CENTER_CENTER,
                            ch.to_string(),
                            box_font.clone(),
                            INK2,
                        );
                    }

                    // Boxes 3-8: 6 operator-entered code characters.
                    for i in 0..CODE_LEN {
                        let rect = box_rects[i + 2];
                        let ch_opt = typed_chars.get(i).copied();
                        let is_active = active_slot == Some(i) && (te_focused || !busy);

                        let border = if is_active {
                            Stroke::new(2.0, MAG)
                        } else if ch_opt.is_some() {
                            Stroke::new(2.0, INK)
                        } else {
                            Stroke::new(2.0, LINE)
                        };

                        painter.rect_filled(rect, radius, CARD);
                        painter.rect_stroke(rect, radius, border, StrokeKind::Inside);

                        if let Some(ch) = ch_opt {
                            painter.text(
                                rect.center(),
                                Align2::CENTER_CENTER,
                                ch.to_string(),
                                box_font.clone(),
                                INK,
                            );
                        } else if is_active {
                            let inset = 12.0 * scale;
                            let bar_rect = Rect::from_min_max(
                                pos2(rect.min.x + inset, rect.max.y - 10.0 * scale - 4.0),
                                pos2(rect.max.x - inset, rect.max.y - 10.0 * scale),
                            );
                            painter.rect_filled(bar_rect, CornerRadius::same(2), MAG);
                        }
                    }

                    // Transparent singleline TextEdit over the 6 editable boxes for native focus, paste, and backspace.
                    let editable_rect = Rect::from_min_max(
                        box_rects[2].left_top(),
                        box_rects[TOTAL_BOXES - 1].right_bottom(),
                    );
                    let mut buf = state.chars.clone();
                    let was_full_zt =
                        state.chars.len() == CODE_LEN && state.chars.starts_with("ZT");
                    let is_paste = ui.input(|i| {
                        i.events
                            .iter()
                            .any(|e| matches!(e, egui::Event::Paste(_)))
                    });

                    let te_output = ui
                        .scope_builder(UiBuilder::new().max_rect(editable_rect), |ui| {
                            let vis = ui.visuals_mut();
                            vis.selection.bg_fill = Color32::TRANSPARENT;
                            vis.selection.stroke = Stroke::NONE;
                            vis.text_cursor.stroke = Stroke::NONE;
                            vis.text_cursor.preview = false;
                            vis.text_cursor.blink = false;

                            TextEdit::singleline(&mut buf)
                                .id(te_id)
                                .font(FontId::monospace(14.0))
                                .text_color(Color32::TRANSPARENT)
                                .desired_width(editable_rect.width())
                                .min_size(editable_rect.size())
                                .interactive(!busy)
                                .frame(Frame::new())
                                .show(ui)
                        })
                        .inner;

                    if te_output.response.changed() {
                        let prev = state.chars.clone();
                        // Guard against typing a 7th char into a full "ZTxxxx" code stripping the ZT prefix.
                        if was_full_zt
                            && !is_paste
                            && buf.chars().count() == CODE_LEN + 1
                            && buf.starts_with(&state.chars)
                        {
                            if let Some(extra) = buf.chars().last() {
                                let upper = extra.to_ascii_uppercase();
                                if !CODE_ALPHABET.contains(upper) {
                                    state.last_rejected = Some(upper);
                                    state.hint_flash_until = Some(
                                        Instant::now() + Duration::from_millis(HINT_FLASH_MILLIS),
                                    );
                                }
                            }
                        } else {
                            state.apply_input(&buf);
                        }

                        if buf != state.chars || prev != state.chars {
                            snap_cursor_to_end(ui.ctx(), te_id, state.chars.chars().count());
                        }
                    }

                    if !busy && (row_resp.hovered() || te_output.response.hovered()) {
                        ui.ctx().set_cursor_icon(CursorIcon::Text);
                    }

                    if !busy && (state.needs_focus || row_resp.clicked() || te_output.response.clicked())
                    {
                        te_output.response.request_focus();
                        snap_cursor_to_end(ui.ctx(), te_id, state.chars.chars().count());
                        state.needs_focus = false;
                    }

                    ui.add_space(16.0);

                    // Hint line; flashes in failure/warning tint for ~1.5 s after a disallowed character.
                    let now = Instant::now();
                    let flash_active = match state.hint_flash_until {
                        Some(until) if now < until => {
                            ui.ctx().request_repaint_after(until - now);
                            true
                        }
                        Some(_) => {
                            state.hint_flash_until = None;
                            false
                        }
                        None => false,
                    };

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        if flash_active {
                            Frame::new()
                                .fill(BAD_BG)
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::symmetric(10, 5))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new("Codes never use O, 0, I or 1.")
                                            .font(FontId::proportional(15.0))
                                            .strong()
                                            .color(BAD),
                                    );
                                });
                        } else {
                            ui.label(
                                RichText::new("Codes never use O, 0, I or 1.")
                                    .font(FontId::proportional(15.0))
                                    .color(INK2),
                            );
                        }

                        if !state.chars.is_empty() && state.chars.len() < CODE_LEN {
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!("{}/{CODE_LEN}", state.chars.len()))
                                        .font(FontId::monospace(14.0))
                                        .color(INK2),
                                );
                            });
                        }
                    });

                    ui.add_space(26.0);

                    let can_start = state.chars.len() == CODE_LEN && !busy;
                    let enter_pressed = ui.input(|i| i.key_pressed(egui::Key::Enter));

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 16.0;
                        let btn_label = if busy { "Starting..." } else { "Start print" };
                        let btn = primary_button(ui, btn_label, Some("Enter"), can_start);
                        if btn.clicked() || (can_start && enter_pressed) {
                            action = CodeEntryAction::StartJob(state.full_code());
                        }
                        ui.add(
                            Label::new(
                                RichText::new("Only 1 copy can ever be printed per code.")
                                    .font(FontId::proportional(14.0))
                                    .color(INK2),
                            )
                            .wrap(),
                        );
                    });
                });
            },
        );

        // Right card: recent session jobs (in-memory only).
        ui.allocate_ui_with_layout(
            vec2(right_w, 0.0),
            egui::Layout::top_down(Align::Min),
            |ui| {
                card_frame().show(ui, |ui| {
                    let inner_w = (right_w - 58.0).max(180.0);
                    ui.set_width(inner_w);
                    ui.spacing_mut().item_spacing.y = 0.0;

                    ui.label(
                        RichText::new("Recent jobs (this session only)")
                            .font(FontId::proportional(15.0))
                            .strong()
                            .color(INK2),
                    );
                    ui.add_space(14.0);
                    draw_divider(ui, inner_w);
                    ui.add_space(14.0);

                    if recent_jobs.is_empty() {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        ui.label(
                            RichText::new("No jobs yet this session.")
                                .font(FontId::proportional(16.0))
                                .strong()
                                .color(INK),
                        );
                        ui.add(
                            Label::new(
                                RichText::new(
                                    "Printed, cancelled, and expired outcomes appear here. Pickup codes and document names are never stored.",
                                )
                                .font(FontId::proportional(14.0))
                                .color(INK2),
                            )
                            .wrap(),
                        );
                    } else {
                        for (idx, job) in recent_jobs.iter().take(MAX_RECENT_JOBS).enumerate() {
                            if idx > 0 {
                                ui.add_space(12.0);
                                draw_divider(ui, inner_w);
                                ui.add_space(12.0);
                            }

                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(
                                    RichText::new(&job.time_label)
                                        .font(FontId::monospace(14.0))
                                        .color(INK2),
                                );
                                ui.label(
                                    RichText::new("·")
                                        .font(FontId::proportional(15.0))
                                        .color(INK2),
                                );
                                ui.label(
                                    RichText::new(&job.detail)
                                        .font(FontId::proportional(15.0))
                                        .color(INK),
                                );
                                ui.label(
                                    RichText::new("·")
                                        .font(FontId::proportional(15.0))
                                        .color(INK2),
                                );
                                let result_color = if job.is_ok { OK } else { INK2 };
                                let mut result_text = RichText::new(&job.result_label)
                                    .font(FontId::proportional(15.0))
                                    .color(result_color);
                                if job.is_ok {
                                    result_text = result_text.strong();
                                }
                                ui.label(result_text);
                            });
                        }
                    }
                });
            },
        );
    });

    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_code_input_handles_lowercase_spaces_and_hyphens() {
        assert_eq!(clean_code_input("9k2 m4p"), ("9K2M4P".to_owned(), None));
        assert_eq!(clean_code_input("9k2-m4p"), ("9K2M4P".to_owned(), None));
        assert_eq!(clean_code_input("  9k 2m 4p  "), ("9K2M4P".to_owned(), None));
    }

    #[test]
    fn clean_code_input_strips_pasted_zt_prefix_when_longer_than_six() {
        assert_eq!(clean_code_input("ZT9K2M4P"), ("9K2M4P".to_owned(), None));
        assert_eq!(clean_code_input("zt 9k2 m4p"), ("9K2M4P".to_owned(), None));
        assert_eq!(clean_code_input("zt-9k2-m4p"), ("9K2M4P".to_owned(), None));
    }

    #[test]
    fn clean_code_input_preserves_six_char_code_without_or_with_leading_zt() {
        assert_eq!(clean_code_input("9K2M4P"), ("9K2M4P".to_owned(), None));
        assert_eq!(clean_code_input("ZT9K2M"), ("ZT9K2M".to_owned(), None));
        assert_eq!(clean_code_input("ZT"), ("ZT".to_owned(), None));
    }

    #[test]
    fn clean_code_input_rejects_ambiguous_chars_o_0_i_1() {
        assert_eq!(clean_code_input("O"), ("".to_owned(), Some('O')));
        assert_eq!(clean_code_input("0"), ("".to_owned(), Some('0')));
        assert_eq!(clean_code_input("I"), ("".to_owned(), Some('I')));
        assert_eq!(clean_code_input("1"), ("".to_owned(), Some('1')));
        assert_eq!(
            clean_code_input("ZT9K2O4P"),
            ("9K24P".to_owned(), Some('O'))
        );
        assert_eq!(
            clean_code_input("9K0I1M"),
            ("9KM".to_owned(), Some('0'))
        );
    }

    #[test]
    fn clean_code_input_truncates_to_six_chars() {
        assert_eq!(
            clean_code_input("ZT9K2M4P88"),
            ("9K2M4P".to_owned(), None)
        );
        assert_eq!(
            clean_code_input("ABCDEFGH"),
            ("ABCDEF".to_owned(), None)
        );
    }

    #[test]
    fn state_apply_input_flashes_hint_on_rejected_char() {
        let mut state = CodeEntryState::default();
        assert!(state.apply_input("9k2"));
        assert_eq!(state.chars, "9K2");
        assert!(state.hint_flash_until.is_none());
        assert!(state.last_rejected.is_none());

        assert!(!state.apply_input("9k20"));
        assert_eq!(state.chars, "9K2");
        assert_eq!(state.last_rejected, Some('0'));
        assert!(state.hint_flash_until.is_some());
    }

    #[test]
    fn full_and_formatted_code_match_spec() {
        let mut state = CodeEntryState::default();
        assert_eq!(state.full_code(), "ZT");
        assert_eq!(state.formatted_code(), "ZT ___ ___");

        state.apply_input("9K");
        assert_eq!(state.full_code(), "ZT9K");
        assert_eq!(state.formatted_code(), "ZT 9K_ ___");

        state.apply_input("zt 9k2 m4p");
        assert_eq!(state.full_code(), "ZT9K2M4P");
        assert_eq!(state.formatted_code(), "ZT 9K2 M4P");

        state.clear();
        assert_eq!(state.chars, "");
        assert!(state.needs_focus);
        assert!(state.hint_flash_until.is_none());
        assert!(state.last_rejected.is_none());
    }
}
