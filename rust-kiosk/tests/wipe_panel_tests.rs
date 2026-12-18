use zerotrace_core::wipe_panel::{render_pre_wipe_panel, render_wipe_panel};
use zerotrace_core::{PreWipeView, PrinterClass, WipeTelemetry};

#[test]
fn test_pre_wipe_panel_redacted_no_plaintext_or_ansi_when_disabled() {
    let view = PreWipeView {
        session_id: "sess-demo-001".to_string(),
        kiosk_id: "kiosk-sub-123".to_string(),
        buffer_addr_hex: "0x7f1234560000".to_string(),
        byte_len: 1024,
        key_pinned: true,
        buffer_pinned: false,
        sha256_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .to_string(),
        printer_name: "HP LaserJet M404dn".to_string(),
        printer_class: PrinterClass::DirectRamOnlyIpp,
        document_format: "application/pdf".to_string(),
    };

    let rendered = render_pre_wipe_panel(&view, false);
    assert!(!rendered.contains("\x1b["), "no ANSI escapes when use_color=false");
    assert!(rendered.contains("sess-demo-001"));
    assert!(rendered.contains("kiosk-sub-123"));
    assert!(rendered.contains("HP LaserJet M404dn"));
    assert!(rendered.contains("Direct RAM-Only IPP"));
    assert!(rendered.contains("application/pdf"));
    assert!(rendered.contains("0x7f1234560000"));
    assert!(rendered.contains("1024"));
    assert!(rendered.contains("PINNED (mlock/VirtualLock)"));
    assert!(rendered.contains("UNPINNED"));
    assert!(rendered.contains("0123456789abcdef..."));
    assert!(rendered.contains("COPIES: 1 (LOCKED)"));
    assert!(rendered.contains("[REDACTED — PLAINTEXT HELD IN LOCKED RAM ONLY]"));
    // Full 64-char sha256 should be truncated to 16-char prefix + "..."
    assert!(!rendered.contains(&view.sha256_hex));
}

#[test]
fn test_post_wipe_panel_hex_dump_verified_and_attestation_states() {
    let telemetry = WipeTelemetry {
        session_id: "sess-demo-002".to_string(),
        kiosk_id: "kiosk-sub-456".to_string(),
        wiped_bytes: 4096,
        verified_zero: true,
        key_pinned: true,
        buffer_pinned: true,
        sha256_hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        buffer_addr_hex: "0x7f9988770000".to_string(),
        non_zero_remaining: 0,
        post_wipe_hex_sample: vec![0x00; 36],
    };

    let sent = render_wipe_panel(&telemetry, Some(true), false);
    assert!(!sent.contains("\x1b["), "no ANSI escapes when use_color=false");
    assert!(sent.contains("sess-demo-002"));
    assert!(sent.contains("kiosk-sub-456"));
    assert!(sent.contains("0x7f9988770000"));
    assert!(sent.contains("4096"));
    assert!(sent.contains("NON_ZERO_REMAINING: 0"));
    assert!(sent.contains("WIPE_VERIFIED=0x00"));
    assert!(sent.contains("WS WIPE-ATTESTATION: SENT"));
    assert!(sent.contains("0000: 00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|"));
    assert!(sent.contains("0010: 00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|"));
    // Partial final row (4 bytes)
    assert!(sent.contains("0020: 00 00 00 00"));
    assert!(sent.contains("|....|"));

    let failed_att = render_wipe_panel(&telemetry, Some(false), false);
    assert!(failed_att.contains("WS WIPE-ATTESTATION: FAILED"));

    let pending_att = render_wipe_panel(&telemetry, None, false);
    assert!(pending_att.contains("WS WIPE-ATTESTATION: PENDING"));
}

#[test]
fn test_post_wipe_panel_marks_failed_when_nonzero_remains_and_reports_honest_pin_flags() {
    let dirty_telemetry = WipeTelemetry {
        session_id: "sess-dirty".to_string(),
        kiosk_id: "kiosk-sub-789".to_string(),
        wiped_bytes: 16,
        verified_zero: false,
        key_pinned: false,
        buffer_pinned: false,
        sha256_hex: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        buffer_addr_hex: "0x1000".to_string(),
        non_zero_remaining: 2,
        post_wipe_hex_sample: vec![0x00, 0x41, 0x00, 0xff],
    };

    let panel = render_wipe_panel(&dirty_telemetry, None, false);
    assert!(panel.contains("WIPE_VERIFIED=FAILED"));
    assert!(panel.contains("NON_ZERO_REMAINING: 2"));
    assert!(panel.contains("KEY_PINNED:         UNPINNED"));
    assert!(panel.contains("BUFFER_PINNED:      UNPINNED"));
    assert!(panel.contains("0000: 00 41 00 ff"));
    assert!(panel.contains("|.A..|"));

    // Even if verified_zero were mistakenly true, non_zero_remaining > 0 must mark FAILED.
    let inconsistent = WipeTelemetry {
        verified_zero: true,
        non_zero_remaining: 1,
        post_wipe_hex_sample: vec![],
        ..dirty_telemetry
    };
    let panel_empty = render_wipe_panel(&inconsistent, Some(true), true);
    assert!(panel_empty.contains("WIPE_VERIFIED=FAILED"));
    assert!(panel_empty.contains("\x1b["), "ANSI escapes emitted when use_color=true");
}
