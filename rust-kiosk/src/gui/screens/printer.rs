//! Printer setup screen for the Shred Print kiosk GUI (spec §2.2).
//!
//! Displays only real values reported by [`PrinterInfo`] from `ipp::probe_printer`;
//! colour and duplex capabilities are never fabricated.

use egui::{
    vec2, Align, CornerRadius, FontId, Frame, Label, Margin, RichText, Stroke, TextEdit, Ui,
};

use crate::gui::errors::ErrorView;
use crate::gui::theme::{
    card_frame, error_card_frame, paint_left_accent_bar, primary_button,
    secondary_button, tag_pill, BAD, CARD, INK, INK2, LINE, OK, OK_BG, PAPER, WARN, WARN_BG,
    WIPED_BG,
};
use crate::ipp::PrinterTlsMode;
use crate::types::{PrinterClass, PrinterInfo};

const CARD_GAP: f32 = 28.0;
const LEFT_RATIO: f32 = 1.55;
const RIGHT_RATIO: f32 = 1.0;
const FIELD_HEIGHT: f32 = 50.0;

/// UI state for the printer setup / probe screen.
pub struct PrinterSetupState {
    pub uri_input: String,
    pub probing: bool,
    pub probed: Option<PrinterInfo>,
    pub pinned_cert_sha256: Option<String>,
    pub observed_cert_sha256: Option<String>,
    pub tls_mode: Option<PrinterTlsMode>,
    pub error: Option<ErrorView>,
    pub can_cancel_back: bool,
}

impl PrinterSetupState {
    /// Creates a new printer setup state with an optional starting URI.
    pub fn new(initial_uri: String, can_cancel_back: bool) -> Self {
        Self {
            uri_input: initial_uri,
            probing: false,
            probed: None,
            pinned_cert_sha256: None,
            observed_cert_sha256: None,
            tls_mode: None,
            error: None,
            can_cancel_back,
        }
    }
}

/// Action emitted by [`show`].
pub enum PrinterSetupAction {
    None,
    Probe { uri: String },
    UsePrinter(PrinterInfo),
    ClearPin,
    Back,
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

fn tier_tag_colors(class: PrinterClass) -> (egui::Color32, egui::Color32) {
    match class {
        PrinterClass::DirectRamOnlyIpp => (OK, OK_BG),
        PrinterClass::DriverSpoolerMode | PrinterClass::CommercialCopierMfp => (WARN, WARN_BG),
        PrinterClass::Unknown => (INK2, WIPED_BG),
    }
}

fn format_supported_formats(formats: &[String]) -> String {
    if formats.is_empty() {
        return "Not reported".to_owned();
    }
    formats
        .iter()
        .map(|raw| {
            let trimmed = raw.trim();
            match trimmed.to_ascii_lowercase().as_str() {
                "application/pdf" => "PDF",
                "image/pwg-raster" => "PWG raster",
                "image/urf" => "Apple Raster",
                "application/octet-stream" => "Raw",
                _ => trimmed,
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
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

fn draw_divider(ui: &mut Ui, width: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(width, 1.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::ZERO, LINE);
}

/// Renders the two-card printer setup screen and returns any operator action.
pub fn show(ui: &mut Ui, state: &mut PrinterSetupState) -> PrinterSetupAction {
    let mut action = PrinterSetupAction::None;

    let total_w = ui.available_width();
    let content_w = (total_w - CARD_GAP).max(320.0);
    let left_w = content_w * (LEFT_RATIO / (LEFT_RATIO + RIGHT_RATIO));
    let right_w = content_w - left_w;

    if state.can_cancel_back
        && !state.probing
        && ui.input(|i| i.key_pressed(egui::Key::Escape))
    {
        return PrinterSetupAction::Back;
    }

    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = CARD_GAP;

        // Left card: URI input, allowlist/probe errors, and actions.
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
                            RichText::new("Choose the shop printer")
                                .font(FontId::proportional(34.0))
                                .strong()
                                .color(INK),
                        )
                        .wrap(),
                    );
                    ui.add_space(6.0);
                    ui.add(
                        Label::new(
                            RichText::new(
                                "Network printers on port 631. Virtual PDF/XPS printers and this computer are blocked.",
                            )
                            .font(FontId::proportional(17.0))
                            .color(INK2),
                        )
                        .wrap(),
                    );

                    ui.add_space(24.0);
                    ui.label(
                        RichText::new("Printer address")
                            .font(FontId::proportional(15.0))
                            .strong()
                            .color(INK),
                    );
                    ui.add_space(6.0);

                    let uri_id = ui.make_persistent_id("shredprint_printer_uri");
                    let uri_focused = ui.memory(|m| m.has_focus(uri_id));

                    let uri_resp = ui.add(
                        TextEdit::singleline(&mut state.uri_input)
                            .id(uri_id)
                            .font(FontId::monospace(17.0))
                            .text_color(INK)
                            .hint_text("ipp://192.168.1.50/ipp/print")
                            .desired_width(f32::INFINITY)
                            .min_size(vec2(inner_w, FIELD_HEIGHT))
                            .align(egui::Align2::LEFT_CENTER)
                            .interactive(!state.probing)
                            .frame(input_frame(uri_focused, state.probing)),
                    );

                    // Editing the URI invalidates the previous probe so stale info cannot be saved.
                    if uri_resp.changed() {
                        state.probed = None;
                        state.observed_cert_sha256 = None;
                        state.tls_mode = None;
                        state.error = None;
                    }

                    if !state.probing && ui.memory(|m| m.focused().is_none()) {
                        uri_resp.request_focus();
                    }

                    if let Some(ref err) = state.error {
                        ui.add_space(18.0);
                        error_banner(ui, err);
                    }

                    ui.add_space(24.0);

                    let can_probe = !state.probing && !state.uri_input.trim().is_empty();
                    let can_use = state.probed.is_some() && !state.probing;
                    let enter_pressed = ui.input(|i| i.key_pressed(egui::Key::Enter));

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        ui.spacing_mut().item_spacing.y = 10.0;

                        // Keep exactly one filled primary CTA matching what Enter does (Hick's Law).
                        if state.probed.is_some() {
                            if primary_button(ui, "Use this printer", Some("Enter"), can_use)
                                .clicked()
                            {
                                if let Some(ref info) = state.probed {
                                    action = PrinterSetupAction::UsePrinter(info.clone());
                                }
                            }
                            let probe_label = if state.probing {
                                "Checking..."
                            } else {
                                "Check again"
                            };
                            if secondary_button(ui, probe_label, None, can_probe).clicked() {
                                action = PrinterSetupAction::Probe {
                                    uri: state.uri_input.trim().to_owned(),
                                };
                            }
                        } else {
                            let probe_label = if state.probing {
                                "Checking..."
                            } else {
                                "Check printer"
                            };
                            if primary_button(ui, probe_label, Some("Enter"), can_probe).clicked() {
                                action = PrinterSetupAction::Probe {
                                    uri: state.uri_input.trim().to_owned(),
                                };
                            }
                            let _ = secondary_button(ui, "Use this printer", None, false);
                        }

                        if state.can_cancel_back
                            && secondary_button(ui, "Back", Some("Esc"), !state.probing).clicked()
                        {
                            action = PrinterSetupAction::Back;
                        }
                    });

                    if matches!(action, PrinterSetupAction::None) && enter_pressed && !state.probing
                    {
                        if let Some(ref info) = state.probed {
                            action = PrinterSetupAction::UsePrinter(info.clone());
                        } else if uri_resp.lost_focus() && can_probe {
                            action = PrinterSetupAction::Probe {
                                uri: state.uri_input.trim().to_owned(),
                            };
                        }
                    }
                });
            },
        );

        // Right card: probed printer summary and security tier.
        ui.allocate_ui_with_layout(
            vec2(right_w, 0.0),
            egui::Layout::top_down(Align::Min),
            |ui| {
                card_frame().show(ui, |ui| {
                    let inner_w = (right_w - 58.0).max(180.0);
                    ui.set_width(inner_w);
                    ui.spacing_mut().item_spacing.y = 0.0;

                    ui.label(
                        RichText::new("Printer found")
                            .font(FontId::proportional(14.0))
                            .strong()
                            .color(INK2),
                    );
                    ui.add_space(12.0);

                    if let Some(ref info) = state.probed {
                        ui.add(
                            Label::new(
                                RichText::new(&info.name)
                                    .font(FontId::proportional(24.0))
                                    .strong()
                                    .color(INK),
                            )
                            .wrap(),
                        );

                        if let Some(ref model) = info.make_and_model {
                            let trimmed = model.trim();
                            if !trimmed.is_empty() && trimmed != info.name.trim() {
                                ui.add_space(4.0);
                                ui.add(
                                    Label::new(
                                        RichText::new(trimmed)
                                            .font(FontId::proportional(15.0))
                                            .color(INK2),
                                    )
                                    .wrap(),
                                );
                            }
                        }

                        ui.add_space(12.0);
                        let (fg, bg) = tier_tag_colors(info.class);
                        tag_pill(ui, info.class.as_wire_str(), fg, bg);

                        ui.add_space(20.0);
                        draw_divider(ui, inner_w);
                        ui.add_space(16.0);

                        // Stacked like "Address": a long format list must wrap inside this card.
                        // (A one-line key/value row cannot wrap and pushed the card over the
                        // left one, hiding its Back button.)
                        let formats = format_supported_formats(&info.supported_formats);
                        ui.label(
                            RichText::new("Formats")
                                .font(FontId::proportional(15.0))
                                .color(INK2),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            Label::new(
                                RichText::new(&formats)
                                    .font(FontId::proportional(15.0))
                                    .color(INK),
                            )
                            .wrap(),
                        );

                        ui.add_space(12.0);
                        ui.label(
                            RichText::new("Address")
                                .font(FontId::proportional(15.0))
                                .color(INK2),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            Label::new(
                                RichText::new(&info.uri)
                                    .font(FontId::monospace(14.0))
                                    .color(INK),
                            )
                            .wrap(),
                        );

                        ui.add_space(16.0);
                        ui.label(
                            RichText::new("Link security")
                                .font(FontId::proportional(15.0))
                                .color(INK2),
                        );
                        ui.add_space(6.0);
                        let effective_mode = state.tls_mode.unwrap_or_else(|| {
                            crate::ipp::determine_printer_tls_mode(
                                &info.uri,
                                state.pinned_cert_sha256.as_deref(),
                            )
                        });
                        match effective_mode {
                            PrinterTlsMode::IppsPinned => {
                                tag_pill(ui, "Encrypted (TLS pinned)", OK, OK_BG);
                            }
                            PrinterTlsMode::IppsUnpinned => {
                                tag_pill(ui, "Encrypted (unpinned)", WARN, WARN_BG);
                            }
                            PrinterTlsMode::IppPlaintext => {
                                tag_pill(ui, "Unencrypted (IPP)", WARN, WARN_BG);
                            }
                        }

                        let display_fp = state
                            .observed_cert_sha256
                            .as_deref()
                            .or(state.pinned_cert_sha256.as_deref());
                        if let Some(fp) = display_fp {
                            let short = if fp.len() > 24 {
                                format!("{}…{}", &fp[..12], &fp[fp.len() - 12..])
                            } else {
                                fp.to_owned()
                            };
                            ui.add_space(8.0);
                            ui.add(
                                Label::new(
                                    RichText::new(format!("SHA-256: {short}"))
                                        .font(FontId::monospace(13.0))
                                        .color(INK2),
                                )
                                .wrap(),
                            );
                            if effective_mode == PrinterTlsMode::IppsUnpinned {
                                ui.add_space(4.0);
                                ui.add(
                                    Label::new(
                                        RichText::new(
                                            "Saved as pinned when you choose Use this printer.",
                                        )
                                        .font(FontId::proportional(13.0))
                                        .color(INK2),
                                    )
                                    .wrap(),
                                );
                            }
                        }

                        if state.pinned_cert_sha256.is_some() {
                            ui.add_space(10.0);
                            if secondary_button(ui, "Clear pin", None, !state.probing).clicked() {
                                action = PrinterSetupAction::ClearPin;
                            }
                        }

                        ui.add_space(20.0);
                        draw_divider(ui, inner_w);
                        ui.add_space(14.0);
                    } else if state.probing {
                        ui.label(
                            RichText::new("Checking printer...")
                                .font(FontId::proportional(20.0))
                                .strong()
                                .color(INK),
                        );
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(
                                "Reading the printer's name, security tier, and supported formats.",
                            )
                            .font(FontId::proportional(15.0))
                            .color(INK2),
                        );
                        ui.add_space(20.0);
                        draw_divider(ui, inner_w);
                        ui.add_space(14.0);
                    } else {
                        ui.label(
                            RichText::new("No printer checked yet.")
                                .font(FontId::proportional(20.0))
                                .strong()
                                .color(INK2),
                        );
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(
                                "Enter the printer address on the left, then choose Check printer.",
                            )
                            .font(FontId::proportional(15.0))
                            .color(INK2),
                        );
                        ui.add_space(20.0);
                        draw_divider(ui, inner_w);
                        ui.add_space(14.0);
                    }

                    ui.label(
                        RichText::new("Customers see this tier before they approve.")
                            .font(FontId::proportional(14.0))
                            .color(INK2),
                    );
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
    fn format_supported_formats_maps_known_mime_types() {
        assert_eq!(format_supported_formats(&[]), "Not reported");
        let list = vec![
            "application/pdf".to_owned(),
            "image/pwg-raster".to_owned(),
            "application/octet-stream".to_owned(),
        ];
        assert_eq!(format_supported_formats(&list), "PDF, PWG raster, Raw");
    }
}
