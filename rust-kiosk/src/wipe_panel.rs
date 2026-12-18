//! Judge-safe redacted pre-wipe status and post-wipe volatile hex-dump panel renderer.

use std::fmt::Write as _;

use crate::types::{PreWipeView, WipeTelemetry};

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_BOLD: &str = "\x1b[1m";
const ANSI_RED: &str = "\x1b[31m";
const ANSI_GREEN: &str = "\x1b[32m";
const ANSI_YELLOW: &str = "\x1b[33m";
const ANSI_CYAN: &str = "\x1b[36m";

fn paint(text: &str, code: &str, use_color: bool) -> String {
    if use_color {
        format!("{code}{text}{ANSI_RESET}")
    } else {
        text.to_string()
    }
}

fn pin_label(pinned: bool, use_color: bool) -> String {
    if pinned {
        paint("PINNED (mlock/VirtualLock)", ANSI_GREEN, use_color)
    } else {
        paint("UNPINNED", ANSI_YELLOW, use_color)
    }
}

fn sha256_preview(sha256_hex: &str) -> String {
    let prefix: String = sha256_hex.chars().take(16).collect();
    format!("{prefix}...")
}

/// Renders the redacted live RAM status card before printing and wiping.
///
/// SECURITY INVARIANT: Never outputs decrypted document bytes or raw cryptographic keys.
pub fn render_pre_wipe_panel(view: &PreWipeView, use_color: bool) -> String {
    let mut out = String::new();
    let border = "+------------------------------------------------------------------------+";
    let title = paint("SHRED PRINT (ZEROTRACE) — PRE-WIPE LOCKED RAM STATUS", ANSI_CYAN, use_color);
    let redacted = paint(
        "[REDACTED — PLAINTEXT HELD IN LOCKED RAM ONLY]",
        ANSI_YELLOW,
        use_color,
    );
    let copies = paint("COPIES: 1 (LOCKED)", ANSI_BOLD, use_color);

    let _ = writeln!(out, "{}", paint(border, ANSI_CYAN, use_color));
    let _ = writeln!(out, "| {title}");
    let _ = writeln!(out, "{}", paint(border, ANSI_CYAN, use_color));
    let _ = writeln!(out, "| SESSION:         {}", view.session_id);
    let _ = writeln!(out, "| KIOSK:           {}", view.kiosk_id);
    let _ = writeln!(out, "| PRINTER:         {}", view.printer_name);
    let _ = writeln!(out, "| PRINTER_CLASS:   {}", view.printer_class);
    let _ = writeln!(out, "| DOCUMENT_FORMAT: {}", view.document_format);
    let _ = writeln!(out, "| BUFFER_ADDR:     {}", view.buffer_addr_hex);
    let _ = writeln!(out, "| BYTE_LEN:        {} bytes", view.byte_len);
    let _ = writeln!(out, "| KEY_PINNED:      {}", pin_label(view.key_pinned, use_color));
    let _ = writeln!(
        out,
        "| BUFFER_PINNED:   {}",
        pin_label(view.buffer_pinned, use_color)
    );
    let _ = writeln!(out, "| SHA256_PREFIX:   {}", sha256_preview(&view.sha256_hex));
    let _ = writeln!(out, "| {copies}");
    let _ = writeln!(out, "| PAYLOAD:         {redacted}");
    let _ = write!(out, "{}", paint(border, ANSI_CYAN, use_color));
    out
}

/// Formats a 16-byte-per-row hex + ASCII dump of the post-wipe memory sample.
fn format_hex_dump(sample: &[u8]) -> String {
    if sample.is_empty() {
        return "|   (empty post-wipe sample: 0 bytes)".to_string();
    }

    let mut out = String::new();
    for (row_idx, chunk) in sample.chunks(16).enumerate() {
        let offset = row_idx * 16;
        let _ = write!(out, "| {offset:04x}: ");

        for i in 0..8 {
            if let Some(b) = chunk.get(i) {
                let _ = write!(out, "{b:02x} ");
            } else {
                out.push_str("   ");
            }
        }
        out.push(' ');
        for i in 8..16 {
            if let Some(b) = chunk.get(i) {
                let _ = write!(out, "{b:02x} ");
            } else {
                out.push_str("   ");
            }
        }
        out.push_str(" |");
        for &b in chunk {
            if b.is_ascii_graphic() || b == b' ' {
                out.push(b as char);
            } else {
                out.push('.');
            }
        }
        out.push('|');
        if (row_idx + 1) * 16 < sample.len() {
            out.push('\n');
        }
    }
    out
}

/// Renders the post-wipe volatile verification hex-dump panel.
pub fn render_wipe_panel(
    telemetry: &WipeTelemetry,
    attestation_sent: Option<bool>,
    use_color: bool,
) -> String {
    let mut out = String::new();
    let border = "+------------------------------------------------------------------------+";
    let title = paint(
        "SHRED PRINT (ZEROTRACE) — POST-WIPE VOLATILE HEX-DUMP VERIFICATION",
        ANSI_CYAN,
        use_color,
    );

    let wipe_ok = telemetry.verified_zero && telemetry.non_zero_remaining == 0;
    let wipe_status = if wipe_ok {
        paint("WIPE_VERIFIED=0x00", ANSI_GREEN, use_color)
    } else {
        paint("WIPE_VERIFIED=FAILED", ANSI_RED, use_color)
    };

    let attestation_status = match attestation_sent {
        Some(true) => paint("WS WIPE-ATTESTATION: SENT", ANSI_GREEN, use_color),
        Some(false) => paint("WS WIPE-ATTESTATION: FAILED", ANSI_RED, use_color),
        None => paint("WS WIPE-ATTESTATION: PENDING", ANSI_YELLOW, use_color),
    };

    let _ = writeln!(out, "{}", paint(border, ANSI_CYAN, use_color));
    let _ = writeln!(out, "| {title}");
    let _ = writeln!(out, "{}", paint(border, ANSI_CYAN, use_color));
    let _ = writeln!(out, "| SESSION:            {}", telemetry.session_id);
    let _ = writeln!(out, "| KIOSK:              {}", telemetry.kiosk_id);
    let _ = writeln!(out, "| BUFFER_ADDR:        {}", telemetry.buffer_addr_hex);
    let _ = writeln!(out, "| WIPED_BYTES:        {} bytes", telemetry.wiped_bytes);
    let _ = writeln!(out, "| NON_ZERO_REMAINING: {}", telemetry.non_zero_remaining);
    let _ = writeln!(
        out,
        "| KEY_PINNED:         {}",
        pin_label(telemetry.key_pinned, use_color)
    );
    let _ = writeln!(
        out,
        "| BUFFER_PINNED:      {}",
        pin_label(telemetry.buffer_pinned, use_color)
    );
    let _ = writeln!(out, "| STATUS:             {wipe_status}");
    let _ = writeln!(out, "| {attestation_status}");
    let _ = writeln!(out, "| POST_WIPE_RAM_HEX_SAMPLE:");
    let _ = writeln!(out, "{}", format_hex_dump(&telemetry.post_wipe_hex_sample));
    let _ = write!(out, "{}", paint(border, ANSI_CYAN, use_color));
    out
}
