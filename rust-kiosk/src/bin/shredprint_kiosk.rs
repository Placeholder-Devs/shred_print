#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Desktop kiosk entrypoint for Shred Print (`shredprint-kiosk`).
//!
//! Launches the full-screen `egui`/`eframe` operator window on top of `zerotrace-core`.
//! Pass `--demo` to start in demo mode (banner, loopback test printer allowed, 125% zoom,
//! and slower wipe-proof animation).

use zerotrace_core::gui::app::ShredPrintApp;
use zerotrace_core::gui::win32::{SingleInstanceGuard, SINGLE_INSTANCE_MUTEX_NAME};

fn main() -> eframe::Result {
    // Before any document is handled: ask the OS not to write crash dumps of this process
    // (they would contain decrypted document memory).
    let _hardening = zerotrace_core::hardening::harden_process();

    let _instance_guard = match SingleInstanceGuard::try_acquire(SINGLE_INSTANCE_MUTEX_NAME) {
        Some(guard) => guard,
        None => return Ok(()),
    };

    let demo_flag = std::env::args().skip(1).any(|arg| arg == "--demo");

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Shred Print Kiosk")
            .with_inner_size([1366.0, 768.0])
            .with_min_inner_size([1280.0, 720.0])
            .with_maximized(true),
        ..Default::default()
    };

    eframe::run_native(
        "Shred Print Kiosk",
        options,
        Box::new(move |cc| Ok(Box::new(ShredPrintApp::new(cc, demo_flag)))),
    )
}
