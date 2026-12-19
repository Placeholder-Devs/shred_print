//! Operator sign-in screen for the Shred Print kiosk GUI (spec §2.1).
//!
//! Security invariants:
//! - Passwords live in [`Zeroizing<String>`] in memory only and are never saved to disk.
//! - On submit, the password buffer is moved out via [`std::mem::take`] and the field's
//!   backing buffer is zeroized immediately.
//! - `SignInState` deliberately does not implement `Debug` so password bytes cannot be
//!   formatted accidentally.

use egui::{
    vec2, Align, CornerRadius, CursorIcon, FontId, Frame, Label, Layout, Margin, RichText, Sense,
    Stroke, TextEdit, Ui,
};
use zeroize::{Zeroize, Zeroizing};

use crate::gui::errors::ErrorView;
use crate::gui::theme::{
    card_frame, error_card_frame, paint_left_accent_bar, primary_button, BAD, CARD, INK, INK2, LINE,
    PAPER, WARN,
};

const MAX_CARD_WIDTH: f32 = 560.0;
const FIELD_HEIGHT: f32 = 50.0;

/// UI state for the kiosk Cognito sign-in screen.
pub struct SignInState {
    pub username: String,
    pub password: Zeroizing<String>,
    pub busy: bool,
    pub error: Option<ErrorView>,
    pub request_focus_password: bool,
    pub show_password: bool,
}

impl Default for SignInState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl SignInState {
    /// Creates a new sign-in state, optionally pre-filling the kiosk username.
    ///
    /// When a username is pre-filled, initial focus lands directly in the password field.
    pub fn new(prefill_username: Option<String>) -> Self {
        let username = prefill_username.unwrap_or_default();
        let request_focus_password = !username.trim().is_empty();
        Self {
            username,
            password: Zeroizing::new(String::new()),
            busy: false,
            error: None,
            request_focus_password,
            show_password: false,
        }
    }

    /// Wipes the in-memory password buffer in place and empties the field.
    pub fn zeroize_password(&mut self) {
        self.password.zeroize();
        self.show_password = false;
    }
}

/// Action emitted by [`show`].
pub enum SignInAction {
    None,
    Submit {
        username: String,
        password: Zeroizing<String>,
    },
}

fn input_frame(focused: bool, busy: bool) -> Frame {
    let stroke = if focused && !busy {
        Stroke::new(2.0, INK)
    } else {
        Stroke::new(1.0, LINE)
    };
    Frame::new()
        .fill(if busy { PAPER } else { CARD })
        .stroke(stroke)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(14, 12))
}

fn error_banner(ui: &mut Ui, err: &ErrorView) {
    let bar_color = if err.is_soft_warning { WARN } else { BAD };
    let title_color = if err.is_soft_warning { WARN } else { BAD };

    let resp = error_card_frame(err.is_soft_warning)
        .inner_margin(Margin::symmetric(20, 14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.add(
                Label::new(
                    RichText::new(&err.headline)
                        .font(FontId::proportional(16.0))
                        .strong()
                        .color(title_color),
                )
                .wrap(),
            );
            ui.add(
                Label::new(
                    RichText::new(&err.instruction)
                        .font(FontId::proportional(15.0))
                        .color(INK),
                )
                .wrap(),
            );
            if !err.technical_detail.is_empty() {
                ui.add_space(2.0);
                ui.add(
                    Label::new(
                        RichText::new(&err.technical_detail)
                            .font(FontId::monospace(14.0))
                            .color(INK2),
                    )
                    .wrap(),
                );
            }
        });
    paint_left_accent_bar(ui, resp.response.rect, bar_color, 5.0);
}

/// Renders the centered kiosk sign-in card and returns any submitted action.
pub fn show(ui: &mut Ui, state: &mut SignInState) -> SignInAction {
    let mut action = SignInAction::None;

    let avail_w = ui.available_width();
    let avail_h = ui.available_height();
    let card_w = avail_w.clamp(320.0, MAX_CARD_WIDTH);
    let side_pad = ((avail_w - card_w) * 0.5).max(0.0);
    let top_pad = ((avail_h - 460.0) * 0.35).clamp(0.0, 56.0);

    ui.add_space(top_pad);

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.add_space(side_pad);

        ui.allocate_ui_with_layout(
            vec2(card_w, 0.0),
            egui::Layout::top_down(Align::Min),
            |ui| {
                card_frame().show(ui, |ui| {
                    let inner_w = (card_w - 58.0).max(200.0);
                    ui.set_width(inner_w);
                    ui.spacing_mut().item_spacing.y = 0.0;

                    ui.add(
                        Label::new(
                            RichText::new("Sign in this kiosk")
                                .font(FontId::proportional(34.0))
                                .strong()
                                .color(INK),
                        )
                        .wrap(),
                    );
                    ui.add_space(6.0);
                    ui.add(
                        Label::new(
                            RichText::new("Use the kiosk account, not your personal one.")
                                .font(FontId::proportional(17.0))
                                .color(INK2),
                        )
                        .wrap(),
                    );

                    ui.add_space(24.0);
                    ui.label(
                        RichText::new("Kiosk username")
                            .font(FontId::proportional(15.0))
                            .strong()
                            .color(INK),
                    );
                    ui.add_space(6.0);

                    let user_id = ui.make_persistent_id("shredprint_signin_username");
                    let pass_id = ui.make_persistent_id("shredprint_signin_password");
                    let user_focused = ui.memory(|m| m.has_focus(user_id));
                    let pass_focused = ui.memory(|m| m.has_focus(pass_id));

                    let user_resp = ui.add(
                        TextEdit::singleline(&mut state.username)
                            .id(user_id)
                            .font(FontId::proportional(18.0))
                            .text_color(INK)
                            .hint_text("kiosk-account")
                            .desired_width(f32::INFINITY)
                            .min_size(vec2(inner_w, FIELD_HEIGHT))
                            .align(egui::Align2::LEFT_CENTER)
                            .interactive(!state.busy)
                            .frame(input_frame(user_focused, state.busy)),
                    );

                    ui.add_space(16.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Password")
                                .font(FontId::proportional(15.0))
                                .strong()
                                .color(INK),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let toggle_text = if state.show_password { "Hide" } else { "Show" };
                            let toggle_resp = ui.add(
                                Label::new(
                                    RichText::new(toggle_text)
                                        .font(FontId::proportional(14.0))
                                        .color(INK2),
                                )
                                .sense(if state.busy {
                                    Sense::hover()
                                } else {
                                    Sense::click()
                                }),
                            );
                            if !state.busy && toggle_resp.hovered() {
                                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                            }
                            if !state.busy && toggle_resp.clicked() {
                                state.show_password = !state.show_password;
                            }
                        });
                    });
                    ui.add_space(6.0);

                    let pass_resp = ui.add(
                        TextEdit::singleline(&mut *state.password)
                            .id(pass_id)
                            .password(!state.show_password)
                            .font(FontId::proportional(18.0))
                            .text_color(INK)
                            .hint_text("Enter password")
                            .desired_width(f32::INFINITY)
                            .min_size(vec2(inner_w, FIELD_HEIGHT))
                            .align(egui::Align2::LEFT_CENTER)
                            .interactive(!state.busy)
                            .frame(input_frame(pass_focused, state.busy)),
                    );

                    if state.request_focus_password && !state.busy {
                        pass_resp.request_focus();
                        state.request_focus_password = false;
                    } else if !state.busy && ui.memory(|m| m.focused().is_none()) {
                        if state.username.trim().is_empty() {
                            user_resp.request_focus();
                        } else {
                            pass_resp.request_focus();
                        }
                    }

                    if let Some(ref err) = state.error {
                        ui.add_space(18.0);
                        error_banner(ui, err);
                    }

                    ui.add_space(24.0);

                    let has_username = !state.username.trim().is_empty();
                    let has_password = !state.password.is_empty();
                    let can_submit = !state.busy && has_username && has_password;

                    let enter_pressed = ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let enter_in_user = user_resp.lost_focus() && enter_pressed;
                    let enter_in_pass = pass_resp.lost_focus() && enter_pressed;

                    let mut submitted = false;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 16.0;
                        let btn_label = if state.busy {
                            "Signing in..."
                        } else {
                            "Sign in"
                        };
                        let btn = primary_button(ui, btn_label, Some("Enter"), can_submit);
                        if btn.clicked() {
                            submitted = true;
                        }
                        ui.add(
                            Label::new(
                                RichText::new("Kept in memory only.\nNever saved to this PC.")
                                    .font(FontId::proportional(14.0))
                                    .color(INK2),
                            )
                            .wrap(),
                        );
                    });

                    if !submitted && !state.busy && enter_pressed {
                        if enter_in_user && has_username && !has_password {
                            pass_resp.request_focus();
                        } else if can_submit && (enter_in_user || enter_in_pass || !user_focused) {
                            submitted = true;
                        }
                    }

                    if submitted && can_submit {
                        let username = state.username.trim().to_owned();
                        let moved = std::mem::take(&mut *state.password);
                        state.zeroize_password();
                        state.error = None;
                        action = SignInAction::Submit {
                            username,
                            password: Zeroizing::new(moved),
                        };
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
    fn new_requests_password_focus_only_when_username_prefilled() {
        let empty = SignInState::new(None);
        assert_eq!(empty.username, "");
        assert!(!empty.request_focus_password);

        let blank = SignInState::new(Some("   ".to_owned()));
        assert!(!blank.request_focus_password);

        let prefilled = SignInState::new(Some("kiosk-counter-1".to_owned()));
        assert_eq!(prefilled.username, "kiosk-counter-1");
        assert!(prefilled.request_focus_password);
    }

    #[test]
    fn zeroize_password_clears_secret() {
        let mut state = SignInState::new(Some("kiosk-1".to_owned()));
        state.password = Zeroizing::new("secret-pass".to_owned());
        state.zeroize_password();
        assert!(state.password.is_empty());
    }
}
