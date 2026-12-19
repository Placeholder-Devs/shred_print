//! Root `eframe::App` state machine and shared window chrome for the Shred Print kiosk GUI.
//!
//! Renders the persistent frame from `SHREDPRINT_KIOSK_GUI_SPEC.md` §2.0 (optional demo
//! banner, top status bar, 5-step progress bar, active screen stage, footer with session
//! counts and keyboard hints), dispatches commands to [`WorkerHandle`], and drains typed
//! [`WorkerMessage`] updates on every frame without blocking the UI thread.
//!
//! Security invariants:
//! - Never stores pickup codes, session IDs, tokens, passwords, or document contents in
//!   persistent config, logs, or recent-job history.
//! - Pre-fills ONLY the kiosk username from `KIOSK_USERNAME` / `ZEROTRACE_KIOSK_USERNAME`
//!   (never reads or populates any password field).
//! - Cancels any in-flight job and waits for the worker thread to wipe and exit on close.

use std::time::{Duration, Instant};

use chrono::Local;
use egui::{
    pos2, vec2, Align, CentralPanel, Color32, CornerRadius, CursorIcon, FontId, Frame, Key, Layout,
    Margin, Panel, Rect, RichText, Sense, Shadow, Stroke, StrokeKind, Ui, ViewportCommand,
};

use crate::gui::config::{self, GuiConfig};
use crate::gui::errors::{self, ErrorAction};
use crate::gui::screens::code::{self, CodeEntryAction, CodeEntryState, RecentJob};
use crate::gui::screens::error::{self, ErrorScreenState};
use crate::gui::screens::printer::{self, PrinterSetupAction, PrinterSetupState};
use crate::gui::screens::printing::{self, PrintingState};
use crate::gui::screens::settings::{self, SettingsAction, SettingsState};
use crate::gui::screens::sign_in::{self, SignInAction, SignInState};
use crate::gui::screens::waiting::{self, WaitingAction, WaitingState};
use crate::gui::screens::wiped::{self, WipedAction, WipedState, AUTO_RETURN_SECS};
use crate::gui::theme;
use crate::gui::win32;
use crate::gui::worker::{WorkerCommand, WorkerHandle, WorkerMessage};
use crate::kiosk_flow::{KioskEvent, KioskFlowError};
use crate::types::{KioskConfig, PrinterInfo, WipeTelemetry, DEFAULT_APPROVAL_TIMEOUT_SECS};
use crate::ws_client::WsError;

const STEP_LABELS: [&str; 5] = ["Code", "Paired", "Approved", "Printing", "Wiped"];
const MAX_RECENT_JOBS: usize = 5;
const WIPE_ANIM_NORMAL_MS: u64 = 600;
const WIPE_ANIM_DEMO_MS: u64 = 1200;
const CLOSE_GRACE_TIMEOUT: Duration = Duration::from_secs(3);

/// Active screen shown in the kiosk stage area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    SignIn,
    PrinterSetup,
    CodeEntry,
    Waiting,
    Printing,
    Wiped,
    Error,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectionStatus {
    Offline,
    SigningIn,
    Online,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepVisual {
    Done,
    Current,
    Future,
}

/// Top-level Shred Print kiosk desktop application.
pub struct ShredPrintApp {
    screen: Screen,
    gui_config: GuiConfig,
    demo_mode: bool,
    is_fullscreen: bool,

    worker: Option<WorkerHandle>,
    signed_in: bool,
    conn_status: ConnectionStatus,

    printer: Option<PrinterInfo>,
    printer_reachable: Option<bool>,
    auto_probe_in_flight: bool,

    sign_in_state: SignInState,
    printer_setup_state: PrinterSetupState,
    code_entry_state: CodeEntryState,
    waiting_state: Option<WaitingState>,
    printing_state: Option<PrintingState>,
    wiped_state: Option<WipedState>,
    error_state: Option<ErrorScreenState>,
    settings_state: SettingsState,
    settings_return_screen: Screen,

    // In-memory per-session counters and recent-job history (never persisted, no secrets/codes).
    printed_count: usize,
    cancelled_count: usize,
    expired_count: usize,
    recent_jobs: Vec<RecentJob>,

    // Per-job transient tracking flags for honest checklists and wipe/error transitions.
    job_active: bool,
    current_job_key_created: bool,
    current_job_downloaded: bool,
    current_job_printed: bool,
    current_job_buffer_wiped: bool,
    pending_attestation: Option<bool>,
    /// (encrypted, rendered_raster, printer_confirmed) of the last print, for the wipe screen.
    pending_print_link: Option<(bool, bool, bool)>,
    pending_page_estimate: Option<usize>,
    pending_wipe_telemetry: Option<WipeTelemetry>,

    // Graceful window-close guard when a job is mid-flight.
    close_pending: bool,
    close_requested_at: Option<Instant>,
    capture_exclusion_dirty: bool,
}

impl ShredPrintApp {
    /// Creates and initializes the kiosk GUI, theme, settings, and background worker thread.
    pub fn new(cc: &eframe::CreationContext<'_>, demo_cli: bool) -> Self {
        theme::install(&cc.egui_ctx);

        let gui_config = config::load_config();
        let demo_mode = demo_cli || gui_config.demo_mode;
        let zoom_factor = if demo_mode {
            1.25
        } else {
            config::sanitize_text_size(gui_config.text_size_pct) as f32 / 100.0
        };
        cc.egui_ctx.set_zoom_factor(zoom_factor);
        let _ = win32::set_capture_exclusion(cc, !demo_mode);

        let kiosk_config = KioskConfig {
            allow_local_mock_ipp: demo_mode,
            pinned_printer_cert_sha256: gui_config.pinned_printer_cert_sha256.clone(),
            ..KioskConfig::default()
        };
        let worker = WorkerHandle::spawn(cc.egui_ctx.clone(), kiosk_config);

        let prefill_username = read_env_username();
        let initial_uri = gui_config.printer_uri.clone();
        let mut printer_setup_state = PrinterSetupState::new(initial_uri, false);
        printer_setup_state.pinned_cert_sha256 = gui_config.pinned_printer_cert_sha256.clone();
        let settings_state = SettingsState::from_config(&gui_config, String::new());

        Self {
            screen: Screen::SignIn,
            gui_config,
            demo_mode,
            is_fullscreen: false,

            worker: Some(worker),
            signed_in: false,
            conn_status: ConnectionStatus::Offline,

            printer: None,
            printer_reachable: None,
            auto_probe_in_flight: false,

            sign_in_state: SignInState::new(prefill_username),
            printer_setup_state,
            code_entry_state: CodeEntryState::default(),
            waiting_state: None,
            printing_state: None,
            wiped_state: None,
            error_state: None,
            settings_state,
            settings_return_screen: Screen::CodeEntry,

            printed_count: 0,
            cancelled_count: 0,
            expired_count: 0,
            recent_jobs: Vec::new(),

            job_active: false,
            current_job_key_created: false,
            current_job_downloaded: false,
            current_job_printed: false,
            current_job_buffer_wiped: false,
            pending_attestation: None,
            pending_print_link: None,
            pending_page_estimate: None,
            pending_wipe_telemetry: None,

            close_pending: false,
            close_requested_at: None,
            capture_exclusion_dirty: false,
        }
    }

    fn send_worker(&self, cmd: WorkerCommand) -> bool {
        self.worker.as_ref().is_some_and(|w| w.send(cmd))
    }

    fn drain_worker(&mut self, ctx: &egui::Context) {
        loop {
            let next_msg = self.worker.as_ref().and_then(WorkerHandle::try_recv);
            let Some(msg) = next_msg else {
                break;
            };
            self.handle_worker_message(msg, ctx);
        }
    }

    fn handle_worker_message(&mut self, msg: WorkerMessage, ctx: &egui::Context) {
        match msg {
            WorkerMessage::SignedIn {
                kiosk_sub: _,
                expires_at_epoch: _,
            } => {
                self.signed_in = true;
                self.conn_status = ConnectionStatus::Online;
                self.sign_in_state.busy = false;
                self.sign_in_state.error = None;
                self.sign_in_state.zeroize_password();

                let saved_uri = self.gui_config.printer_uri.trim().to_owned();
                if !saved_uri.is_empty() {
                    let saved_pin = self.gui_config.pinned_printer_cert_sha256.clone();
                    self.printer_setup_state = PrinterSetupState::new(saved_uri.clone(), true);
                    self.printer_setup_state.pinned_cert_sha256 = saved_pin.clone();
                    self.printer_setup_state.probing = true;
                    self.auto_probe_in_flight = true;
                    self.printer_reachable = None;
                    let _ = self.send_worker(WorkerCommand::Probe {
                        uri: saved_uri,
                        allow_local_mock_ipp: self.demo_mode,
                        pinned_cert_sha256: saved_pin,
                    });
                    self.code_entry_state.needs_focus = true;
                    self.screen = Screen::CodeEntry;
                } else {
                    self.printer_setup_state = PrinterSetupState::new(String::new(), false);
                    self.screen = Screen::PrinterSetup;
                }
            }
            WorkerMessage::SignInFailed(err) => {
                self.signed_in = false;
                self.conn_status = ConnectionStatus::Offline;
                self.sign_in_state.busy = false;
                self.sign_in_state.error = Some(errors::map_sign_in_error(&err));
                self.sign_in_state.zeroize_password();
                self.screen = Screen::SignIn;
            }
            WorkerMessage::TokenRefreshing => {
                self.conn_status = ConnectionStatus::SigningIn;
            }
            WorkerMessage::TokenRefreshed {
                expires_at_epoch: _,
            } => {
                self.conn_status = ConnectionStatus::Online;
            }
            WorkerMessage::TokenRefreshFailed(err) => {
                self.signed_in = false;
                self.conn_status = ConnectionStatus::Offline;
                self.job_active = false;
                self.sign_in_state.busy = false;
                self.sign_in_state.zeroize_password();
                self.waiting_state = None;
                self.printing_state = None;
                self.code_entry_state.clear();

                let view = errors::map_sign_in_error(&err);
                self.error_state = Some(ErrorScreenState {
                    view,
                    key_wiped: self.current_job_key_created,
                    doc_downloaded: self.current_job_downloaded,
                    buffer_wiped: self.current_job_buffer_wiped,
                });
                self.screen = Screen::Error;
            }
            WorkerMessage::ProbeOk {
                info,
                tls_mode,
                observed_cert_sha256,
            } => {
                self.printer = Some(info.clone());
                self.printer_reachable = Some(true);
                self.printer_setup_state.probing = false;
                self.printer_setup_state.probed = Some(info);
                self.printer_setup_state.tls_mode = Some(tls_mode);
                self.printer_setup_state.observed_cert_sha256 = observed_cert_sha256;
                self.printer_setup_state.error = None;
                self.auto_probe_in_flight = false;
            }
            WorkerMessage::ProbeFailed(err) => {
                self.printer_reachable = Some(false);
                self.printer_setup_state.probing = false;
                self.printer_setup_state.probed = None;
                self.printer_setup_state.observed_cert_sha256 = None;
                self.printer_setup_state.tls_mode = None;
                self.printer_setup_state.error = Some(errors::map_probe_error(&err));
                self.auto_probe_in_flight = false;
            }
            WorkerMessage::JobEvent(ev) => self.handle_job_event(ev),
            WorkerMessage::JobFinished => {
                self.job_active = false;
                self.reset_job_flags();
                if self.close_pending {
                    self.close_pending = false;
                    self.close_requested_at = None;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }
    }

    fn handle_job_event(&mut self, event: KioskEvent) {
        match event {
            KioskEvent::Paired { session_id: _ } => {
                if let Some(ref mut ws) = self.waiting_state {
                    ws.paired = true;
                }
            }
            KioskEvent::PubkeySent { key_pinned, sas } => {
                self.current_job_key_created = true;
                if let Some(ref mut ws) = self.waiting_state {
                    ws.pubkey_sent = true;
                    ws.key_pinned = key_pinned;
                    ws.sas_code = Some(sas);
                }
            }
            KioskEvent::WaitingForApproval { timeout } => {
                if let Some(ref mut ws) = self.waiting_state {
                    ws.started_at = Instant::now();
                    ws.timeout = timeout;
                }
            }
            KioskEvent::Approved => {
                if let Some(ref mut ws) = self.waiting_state {
                    ws.approved = true;
                }
            }
            KioskEvent::KeyRelayed => {
                if let Some(ref mut ws) = self.waiting_state {
                    ws.key_relayed = true;
                }
            }
            KioskEvent::PickedUp => {
                if let Some(ref mut ws) = self.waiting_state {
                    ws.picked_up = true;
                }
            }
            KioskEvent::Downloaded { bytes } => {
                self.current_job_downloaded = true;
                if let Some(ref mut ws) = self.waiting_state {
                    ws.downloaded_bytes = Some(bytes);
                }
            }
            KioskEvent::PageEstimate(estimate) => {
                self.pending_page_estimate = estimate;
                if let Some(ref mut ps) = self.printing_state {
                    ps.page_estimate = estimate;
                }
            }
            KioskEvent::Decrypted(view) => {
                self.current_job_downloaded = true;
                self.waiting_state = None;
                self.printing_state = Some(PrintingState {
                    view,
                    page_estimate: self.pending_page_estimate,
                    color_mode_label: None,
                    duplex_label: None,
                });
                self.screen = Screen::Printing;
            }
            KioskEvent::Printed(res) => {
                self.current_job_printed = true;
                self.pending_print_link =
                    Some((res.encrypted, res.rendered_raster, res.printer_confirmed));
                if let Some(telemetry) = self.pending_wipe_telemetry.take() {
                    self.transition_to_wiped(telemetry);
                }
            }
            KioskEvent::Wiped(telemetry) => {
                self.current_job_buffer_wiped = telemetry.verified_zero;
                if self.current_job_printed {
                    self.transition_to_wiped(telemetry);
                } else {
                    self.pending_wipe_telemetry = Some(telemetry);
                }
            }
            KioskEvent::AttestationSent(sent) => {
                if let Some(ref mut ws) = self.wiped_state {
                    ws.attestation_sent = Some(sent);
                } else {
                    self.pending_attestation = Some(sent);
                }
            }
            KioskEvent::Failed {
                stage,
                error,
                print_used_up,
            } => {
                match &error {
                    KioskFlowError::Cancelled => {
                        self.cancelled_count += 1;
                        self.push_recent_job("by operator".to_owned(), "Cancelled", false);
                    }
                    KioskFlowError::Ws(WsError::Denied) => {
                        self.cancelled_count += 1;
                        self.push_recent_job("by customer".to_owned(), "Cancelled", false);
                    }
                    KioskFlowError::Ws(WsError::TimedOut) => {
                        self.expired_count += 1;
                        self.push_recent_job(
                            "not approved in time".to_owned(),
                            "Expired",
                            false,
                        );
                    }
                    _ => {}
                }

                let view = errors::map_kiosk_error(stage, &error, print_used_up);
                self.waiting_state = None;
                self.printing_state = None;
                self.wiped_state = None;
                self.error_state = Some(ErrorScreenState {
                    view,
                    key_wiped: self.current_job_key_created,
                    doc_downloaded: self.current_job_downloaded,
                    buffer_wiped: self.current_job_buffer_wiped,
                });
                self.screen = Screen::Error;
            }
        }
    }

    fn transition_to_wiped(&mut self, telemetry: WipeTelemetry) {
        let anim_ms = if self.demo_mode {
            WIPE_ANIM_DEMO_MS
        } else {
            WIPE_ANIM_NORMAL_MS
        };
        let pages_estimate = self
            .printing_state
            .as_ref()
            .and_then(|p| p.page_estimate)
            .or(self.pending_page_estimate);
        let detail = match pages_estimate {
            Some(pages) if pages > 0 => {
                format!(
                    "{} pages · {}",
                    pages,
                    theme::format_bytes_human(telemetry.wiped_bytes)
                )
            }
            _ => format!("{} · 1 copy", theme::format_bytes_human(telemetry.wiped_bytes)),
        };
        self.printed_count += 1;
        // Honest label: "Sent" when the printer never confirmed the job.
        let confirmed = self.pending_print_link.is_none_or(|(_, _, c)| c);
        self.push_recent_job(detail, if confirmed { "Printed" } else { "Sent" }, true);

        self.printing_state = None;
        self.waiting_state = None;
        self.wiped_state = Some(WipedState {
            telemetry,
            attestation_sent: self.pending_attestation,
            printer_link: self.pending_print_link,
            wiped_at: Instant::now(),
            anim_duration: Duration::from_millis(anim_ms),
            motion_enabled: self.gui_config.motion_enabled,
            pages_estimate,
        });
        self.screen = Screen::Wiped;
    }

    fn reset_job_flags(&mut self) {
        self.current_job_key_created = false;
        self.current_job_downloaded = false;
        self.current_job_printed = false;
        self.current_job_buffer_wiped = false;
        self.pending_attestation = None;
        self.pending_print_link = None;
        self.pending_page_estimate = None;
        self.pending_wipe_telemetry = None;
    }

    fn push_recent_job(&mut self, detail: String, result_label: &str, is_ok: bool) {
        let time_label = Local::now().format("%H:%M").to_string();
        push_recent_job_capped(
            &mut self.recent_jobs,
            RecentJob {
                time_label,
                detail,
                result_label: result_label.to_owned(),
                is_ok,
            },
        );
    }

    fn open_printer_setup(&mut self) {
        let initial_uri = self
            .printer
            .as_ref()
            .map(|p| p.uri.clone())
            .unwrap_or_else(|| self.gui_config.printer_uri.clone());
        let can_back = self.signed_in && self.printer.is_some();
        let existing_probed = self.printer.clone();
        self.printer_setup_state = PrinterSetupState::new(initial_uri, can_back);
        self.printer_setup_state.pinned_cert_sha256 = self.gui_config.pinned_printer_cert_sha256.clone();
        self.printer_setup_state.probed = existing_probed;
        self.screen = Screen::PrinterSetup;
    }

    fn go_to_code_entry(&mut self) {
        self.waiting_state = None;
        self.printing_state = None;
        self.wiped_state = None;
        self.error_state = None;
        self.code_entry_state.needs_focus = true;
        self.screen = Screen::CodeEntry;
    }

    fn start_job(&mut self, code: String) {
        if !self.signed_in || self.job_active {
            return;
        }
        let Some(printer) = self.printer.clone() else {
            self.open_printer_setup();
            return;
        };

        let formatted_code = self.code_entry_state.formatted_code();
        self.code_entry_state.clear();

        self.reset_job_flags();
        self.job_active = true;
        self.waiting_state = Some(WaitingState {
            formatted_code,
            started_at: Instant::now(),
            timeout: Duration::from_secs(DEFAULT_APPROVAL_TIMEOUT_SECS),
            paired: false,
            pubkey_sent: false,
            key_pinned: false,
            sas_code: None,
            approved: false,
            key_relayed: false,
            picked_up: false,
            downloaded_bytes: None,
            cancelling: false,
        });
        self.printing_state = None;
        self.wiped_state = None;
        self.error_state = None;

        let _ = self.send_worker(WorkerCommand::StartJob {
            code,
            printer,
            allow_local_mock_ipp: self.demo_mode,
            approval_timeout_secs: DEFAULT_APPROVAL_TIMEOUT_SECS,
            pinned_cert_sha256: self.gui_config.pinned_printer_cert_sha256.clone(),
        });
        self.screen = Screen::Waiting;
    }

    fn handle_global_shortcuts(&mut self, ctx: &egui::Context) {
        let f11_pressed = ctx.input(|i| i.key_pressed(Key::F11));
        if f11_pressed {
            self.is_fullscreen = !self.is_fullscreen;
            ctx.send_viewport_cmd(ViewportCommand::Fullscreen(self.is_fullscreen));
        }

        let close_requested = ctx.input(|i| i.viewport().close_requested());
        if close_requested && self.job_active {
            if let Some(ref worker) = self.worker {
                worker.cancel_current();
            }
            if !self.close_pending {
                self.close_pending = true;
                self.close_requested_at = Some(Instant::now());
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            } else if self
                .close_requested_at
                .is_some_and(|t| t.elapsed() >= CLOSE_GRACE_TIMEOUT)
            {
                self.close_pending = false;
                self.close_requested_at = None;
            } else {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            }
        }
    }

    fn schedule_repaints(&mut self, ctx: &egui::Context) {
        match self.screen {
            Screen::Waiting => ctx.request_repaint_after(Duration::from_millis(250)),
            Screen::Wiped => {
                if let Some(ref ws) = self.wiped_state {
                    if ws.wiped_at.elapsed() >= Duration::from_secs(AUTO_RETURN_SECS) {
                        self.go_to_code_entry();
                    } else {
                        ctx.request_repaint_after(Duration::from_millis(120));
                    }
                }
            }
            _ => {
                if self.close_pending {
                    ctx.request_repaint_after(Duration::from_millis(100));
                } else {
                    // Keep the top-bar clock fresh while idle without burning CPU.
                    ctx.request_repaint_after(Duration::from_secs(10));
                }
            }
        }
    }

    fn step_states(&self) -> [StepVisual; 5] {
        let awaiting_post_approval = self
            .waiting_state
            .as_ref()
            .is_some_and(|ws| ws.approved || ws.key_relayed || ws.picked_up);
        let err_downloaded = self
            .error_state
            .as_ref()
            .is_some_and(|es| es.doc_downloaded);
        let err_wiped = self
            .error_state
            .as_ref()
            .is_some_and(|es| es.buffer_wiped);
        compute_step_states(self.screen, awaiting_post_approval, err_downloaded, err_wiped)
    }

    fn draw_demo_banner(&self, ui: &mut Ui) {
        if !self.demo_mode {
            return;
        }
        Panel::top("shredprint_demo_banner")
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(theme::MAG)
                    .inner_margin(Margin::symmetric(24, 6))
                    .shadow(Shadow::NONE),
            )
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("Demo mode: printing to local test printer")
                            .font(FontId::proportional(14.0))
                            .strong()
                            .color(Color32::WHITE),
                    );
                });
            });
    }

    fn draw_top_bar(&mut self, ui: &mut Ui) {
        let can_open_printer = self.signed_in
            && !matches!(self.screen, Screen::Waiting | Screen::Printing)
            && !self.job_active;
        let can_open_settings = !matches!(self.screen, Screen::Waiting | Screen::Printing)
            && !self.job_active
            && self.screen != Screen::Settings;

        let mut open_printer = false;
        let mut open_settings = false;
        let shop_name = self.gui_config.shop_name.clone();
        let printer_text = self.printer_chip_display();
        let conn_text = match self.conn_status {
            ConnectionStatus::Online => "Online",
            ConnectionStatus::SigningIn => "Signing in…",
            ConnectionStatus::Offline => "Offline",
        };
        let clock_text = Local::now().format("%H:%M").to_string();

        let resp = Panel::top("shredprint_top_bar")
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(theme::CARD)
                    .inner_margin(Margin::symmetric(24, 12))
                    .shadow(Shadow::NONE),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    theme::draw_shredder_icon(ui, 24.0);
                    ui.label(
                        RichText::new("Shred Print")
                            .font(FontId::proportional(19.0))
                            .strong()
                            .color(theme::INK),
                    );
                    if !shop_name.trim().is_empty() {
                        ui.label(
                            RichText::new(&shop_name)
                                .font(FontId::proportional(15.0))
                                .color(theme::INK2),
                        );
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;

                        // Clock chip (mono HH:MM)
                        Frame::new()
                            .fill(theme::CARD)
                            .stroke(Stroke::new(1.0, theme::LINE))
                            .corner_radius(CornerRadius::same(4))
                            .inner_margin(Margin::symmetric(10, 5))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(&clock_text)
                                        .font(FontId::monospace(15.0))
                                        .color(theme::INK),
                                );
                            });

                        // Settings button (small, off main path)
                        if can_open_settings
                            && draw_clickable_text_chip(
                                ui,
                                "settings_chip",
                                "Settings",
                                Some("Shop name, printer, text size, and demo mode"),
                            )
                        {
                            open_settings = true;
                        }

                        // Connection chip
                        theme::status_chip(ui, theme::INK, conn_text);

                        // Clickable Printer chip
                        let printer_tip = if can_open_printer {
                            Some("Click to check or change the shop printer")
                        } else {
                            None
                        };
                        if draw_clickable_status_chip(
                            ui,
                            &printer_text,
                            can_open_printer,
                            printer_tip,
                        ) {
                            open_printer = true;
                        }
                    });
                });
            });

        paint_bottom_line(ui, resp.response.rect, theme::LINE, 1.0);

        if open_printer {
            self.open_printer_setup();
        } else if open_settings {
            self.open_settings();
        }
    }

    fn open_settings(&mut self) {
        let printer_summary = self
            .printer
            .as_ref()
            .map(|p| format!("{} · {}", p.name, p.class.as_wire_str()))
            .unwrap_or_default();
        self.settings_state = SettingsState::from_config(&self.gui_config, printer_summary);
        self.settings_return_screen = if self.signed_in {
            Screen::CodeEntry
        } else {
            Screen::SignIn
        };
        self.screen = Screen::Settings;
    }

    fn printer_chip_display(&self) -> String {
        match (&self.printer, self.printer_reachable) {
            (Some(info), _) => format!("{} · {}", info.name, info.class.as_wire_str()),
            (None, Some(false)) => "Printer unreachable".to_owned(),
            (None, _) if self.auto_probe_in_flight => "Checking printer…".to_owned(),
            (None, _) => "No printer selected".to_owned(),
        }
    }

    fn draw_step_bar(&self, ui: &mut Ui) {
        let steps = self.step_states();
        let resp = Panel::top("shredprint_step_bar")
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(theme::CARD)
                    .inner_margin(Margin::symmetric(24, 0))
                    .shadow(Shadow::NONE),
            )
            .show(ui, |ui| {
                let total_width = ui.available_width().max(1.0);
                let col_width = total_width / STEP_LABELS.len() as f32;
                let bar_height = 54.0;
                let (bar_rect, _) = ui.allocate_exact_size(vec2(total_width, bar_height), Sense::hover());
                let painter = ui.painter();

                let circle_radius = 12.0;
                let gap = 10.0;
                let mut groups: Vec<(f32, f32, f32)> = Vec::with_capacity(STEP_LABELS.len());
                for (idx, label) in STEP_LABELS.iter().enumerate() {
                    let x0 = bar_rect.min.x + idx as f32 * col_width;
                    let col_rect =
                        Rect::from_min_size(pos2(x0, bar_rect.min.y), vec2(col_width, bar_height));
                    let galley = painter.layout_no_wrap(
                        (*label).to_owned(),
                        FontId::proportional(16.0),
                        theme::INK,
                    );
                    let group_width = circle_radius * 2.0 + gap + galley.size().x;
                    let group_left = col_rect.center().x - group_width * 0.5;
                    groups.push((group_left, group_left + group_width, col_rect.center().y - 1.0));
                }

                // Connecting track segments between steps (Uniform Connectedness + Goal-Gradient).
                for idx in 0..STEP_LABELS.len().saturating_sub(1) {
                    let line_start = groups[idx].1 + 14.0;
                    let line_end = groups[idx + 1].0 - 14.0;
                    if line_end > line_start {
                        let y = groups[idx].2;
                        let conn_color = if matches!(steps[idx], StepVisual::Done) {
                            theme::INK
                        } else {
                            theme::LINE
                        };
                        painter.line_segment(
                            [pos2(line_start, y), pos2(line_end, y)],
                            Stroke::new(1.5, conn_color),
                        );
                    }
                }

                for (idx, (label, state)) in STEP_LABELS.iter().zip(steps.iter()).enumerate() {
                    let x0 = bar_rect.min.x + idx as f32 * col_width;
                    let col_rect = Rect::from_min_size(pos2(x0, bar_rect.min.y), vec2(col_width, bar_height));

                    let text_color = match state {
                        StepVisual::Done | StepVisual::Current => theme::INK,
                        StepVisual::Future => theme::INK2,
                    };
                    let font = FontId::proportional(16.0);
                    let galley = painter.layout_no_wrap((*label).to_owned(), font, text_color);

                    let group_left = groups[idx].0;
                    let center = pos2(group_left + circle_radius, groups[idx].2);

                    match state {
                        StepVisual::Done => {
                            painter.circle_filled(center, circle_radius, theme::INK);
                            let check = Stroke::new(2.0, Color32::WHITE);
                            let p1 = pos2(center.x - 4.8, center.y + 0.4);
                            let p2 = pos2(center.x - 1.3, center.y + 3.9);
                            let p3 = pos2(center.x + 5.0, center.y - 3.6);
                            painter.line_segment([p1, p2], check);
                            painter.line_segment([p2, p3], check);
                        }
                        StepVisual::Current => {
                            painter.circle_stroke(center, circle_radius - 1.0, Stroke::new(2.0, theme::MAG));
                            let num_galley = painter.layout_no_wrap(
                                (idx + 1).to_string(),
                                FontId::monospace(14.0),
                                theme::MAG,
                            );
                            let num_pos = pos2(
                                center.x - num_galley.size().x * 0.5,
                                center.y - num_galley.size().y * 0.5,
                            );
                            painter.galley(num_pos, num_galley, theme::MAG);

                            // 3 px magenta underline across the active column.
                            let underline = Rect::from_min_max(
                                pos2(col_rect.min.x, col_rect.max.y - 3.0),
                                col_rect.max,
                            );
                            painter.rect_filled(underline, CornerRadius::ZERO, theme::MAG);
                        }
                        StepVisual::Future => {
                            painter.circle_stroke(center, circle_radius - 1.0, Stroke::new(1.5, theme::LINE));
                            let num_galley = painter.layout_no_wrap(
                                (idx + 1).to_string(),
                                FontId::monospace(14.0),
                                theme::INK2,
                            );
                            let num_pos = pos2(
                                center.x - num_galley.size().x * 0.5,
                                center.y - num_galley.size().y * 0.5,
                            );
                            painter.galley(num_pos, num_galley, theme::INK2);
                        }
                    }

                    let label_pos = pos2(
                        center.x + circle_radius + gap,
                        col_rect.center().y - galley.size().y * 0.5 - 1.0,
                    );
                    painter.galley(label_pos, galley, text_color);
                }
            });

        paint_bottom_line(ui, resp.response.rect, theme::LINE, 1.0);
    }

    fn draw_footer(&self, ui: &mut Ui) {
        let hint = self.footer_hint();
        let printed = self.printed_count;
        let cancelled = self.cancelled_count;
        let expired = self.expired_count;

        let resp = Panel::bottom("shredprint_footer")
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(theme::CARD)
                    .inner_margin(Margin::symmetric(24, 12))
                    .shadow(Shadow::NONE),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    let text_font = FontId::proportional(15.0);
                    let count_font = FontId::monospace(15.0);
                    ui.label(RichText::new("Today ").font(text_font.clone()).color(theme::INK2));
                    ui.label(
                        RichText::new(printed.to_string())
                            .font(count_font.clone())
                            .strong()
                            .color(theme::INK),
                    );
                    ui.label(
                        RichText::new(" printed · ")
                            .font(text_font.clone())
                            .color(theme::INK2),
                    );
                    ui.label(
                        RichText::new(cancelled.to_string())
                            .font(count_font.clone())
                            .strong()
                            .color(theme::INK),
                    );
                    ui.label(
                        RichText::new(" cancelled · ")
                            .font(text_font.clone())
                            .color(theme::INK2),
                    );
                    ui.label(
                        RichText::new(expired.to_string())
                            .font(count_font)
                            .strong()
                            .color(theme::INK),
                    );
                    ui.label(
                        RichText::new(" expired")
                            .font(text_font.clone())
                            .color(theme::INK2),
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(hint)
                                .font(text_font)
                                .color(theme::INK2),
                        );
                    });
                });
            });

        paint_top_line(ui, resp.response.rect, theme::LINE, 1.0);
    }

    fn footer_hint(&self) -> &'static str {
        match self.screen {
            Screen::SignIn => "[Enter] sign in  [F11] full screen",
            Screen::PrinterSetup => {
                if self.printer_setup_state.can_cancel_back {
                    "[Enter] use printer  [Esc] back  [F11] full screen"
                } else {
                    "[Enter] use printer  [F11] full screen"
                }
            }
            Screen::CodeEntry => "[Enter] start  [F11] full screen",
            Screen::Waiting => "[Esc] cancel  [F11] full screen",
            Screen::Printing => "Printing can't be cancelled once sent",
            Screen::Wiped => "[Enter] next customer  [F11] full screen",
            Screen::Error => "[Enter] continue  [F11] full screen",
            Screen::Settings => "[Enter] save  [Esc] back  [F11] full screen",
        }
    }

    fn draw_stage(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let stage_frame = Frame::new()
            .fill(theme::PAPER)
            .inner_margin(Margin::ZERO)
            .shadow(Shadow::NONE);
        let scroll_id = match self.screen {
            Screen::SignIn => "scroll_sign_in",
            Screen::PrinterSetup => "scroll_printer_setup",
            Screen::CodeEntry => "scroll_code_entry",
            Screen::Waiting => "scroll_waiting",
            Screen::Printing => "scroll_printing",
            Screen::Wiped => "scroll_wiped",
            Screen::Error => "scroll_error",
            Screen::Settings => "scroll_settings",
        };

        CentralPanel::default_margins()
            .frame(stage_frame)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(scroll_id)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        Frame::new()
                            .fill(theme::PAPER)
                            .inner_margin(Margin::symmetric(40, 30))
                            .shadow(Shadow::NONE)
                            .show(ui, |ui| match self.screen {
                Screen::SignIn => {
                    match sign_in::show(ui, &mut self.sign_in_state) {
                        SignInAction::None => {}
                        SignInAction::Submit { username, password } => {
                            self.sign_in_state.zeroize_password();
                            self.sign_in_state.busy = true;
                            self.sign_in_state.error = None;
                            self.conn_status = ConnectionStatus::SigningIn;
                            let _ = self.send_worker(WorkerCommand::SignIn {
                                username,
                                password,
                            });
                        }
                    }
                }
                Screen::PrinterSetup => {
                    match printer::show(ui, &mut self.printer_setup_state) {
                        PrinterSetupAction::None => {}
                        PrinterSetupAction::Probe { uri } => {
                            let pin = if uri.trim() == self.gui_config.printer_uri.trim() {
                                self.printer_setup_state.pinned_cert_sha256.clone()
                            } else {
                                None
                            };
                            self.printer_setup_state.probing = true;
                            self.printer_setup_state.error = None;
                            self.printer_reachable = None;
                            let _ = self.send_worker(WorkerCommand::Probe {
                                uri,
                                allow_local_mock_ipp: self.demo_mode,
                                pinned_cert_sha256: pin,
                            });
                        }
                        PrinterSetupAction::UsePrinter(info) => {
                            let is_tls = info.uri.to_ascii_lowercase().starts_with("ipps://")
                                || info.uri.to_ascii_lowercase().starts_with("https://");
                            let new_pin = if is_tls {
                                self.printer_setup_state
                                    .observed_cert_sha256
                                    .clone()
                                    .or_else(|| {
                                        if info.uri == self.gui_config.printer_uri {
                                            self.gui_config.pinned_printer_cert_sha256.clone()
                                        } else {
                                            None
                                        }
                                    })
                            } else {
                                None
                            };
                            self.gui_config.printer_uri = info.uri.clone();
                            self.gui_config.pinned_printer_cert_sha256 = new_pin.clone();
                            self.printer_setup_state.pinned_cert_sha256 = new_pin;
                            let _ = config::save_config(&self.gui_config);
                            self.printer = Some(info);
                            self.printer_reachable = Some(true);
                            self.go_to_code_entry();
                        }
                        PrinterSetupAction::ClearPin => {
                            self.printer_setup_state.pinned_cert_sha256 = None;
                            self.printer_setup_state.tls_mode = None;
                            self.gui_config.pinned_printer_cert_sha256 = None;
                            let _ = config::save_config(&self.gui_config);
                        }
                        PrinterSetupAction::Back => {
                            self.go_to_code_entry();
                        }
                    }
                }
                Screen::CodeEntry => {
                    let action = code::show(
                        ui,
                        &mut self.code_entry_state,
                        &self.recent_jobs,
                        self.job_active,
                    );
                    match action {
                        CodeEntryAction::None => {}
                        CodeEntryAction::StartJob(code) => self.start_job(code),
                    }
                }
                Screen::Waiting => {
                    let action = if let Some(ref ws) = self.waiting_state {
                        waiting::show(ui, ws)
                    } else {
                        WaitingAction::None
                    };
                    match action {
                        WaitingAction::None => {}
                        WaitingAction::Cancel => {
                            if let Some(ref mut ws) = self.waiting_state {
                                ws.cancelling = true;
                            }
                            let _ = self.send_worker(WorkerCommand::Cancel);
                        }
                    }
                }
                Screen::Printing => {
                    if let Some(ref ps) = self.printing_state {
                        printing::show(ui, ps);
                    }
                }
                Screen::Wiped => {
                    let action = if let Some(ref ws) = self.wiped_state {
                        wiped::show(ui, ws)
                    } else {
                        WipedAction::NextCustomer
                    };
                    match action {
                        WipedAction::None => {}
                        WipedAction::NextCustomer => self.go_to_code_entry(),
                    }
                }
                Screen::Error => {
                    let action = self.error_state.as_ref().and_then(|es| error::show(ui, es));
                    if let Some(err_action) = action {
                        self.handle_error_action(err_action, ctx);
                    }
                }
                Screen::Settings => match settings::show(ui, &mut self.settings_state) {
                    SettingsAction::None => {}
                    SettingsAction::Save(update) => {
                        self.gui_config.shop_name = update.shop_name;
                        self.gui_config.text_size_pct = update.text_size_pct;
                        self.gui_config.motion_enabled = update.motion_enabled;
                        self.gui_config.demo_mode = update.demo_mode;
                        self.demo_mode = update.demo_mode;
                        self.capture_exclusion_dirty = true;
                        let zoom = if self.demo_mode {
                            1.25
                        } else {
                            config::sanitize_text_size(self.gui_config.text_size_pct) as f32 / 100.0
                        };
                        ctx.set_zoom_factor(zoom);
                        let _ = config::save_config(&self.gui_config);
                        if self.settings_return_screen == Screen::CodeEntry {
                            self.go_to_code_entry();
                        } else {
                            self.screen = self.settings_return_screen;
                        }
                    }
                    SettingsAction::OpenPrinterSetup => {
                        self.open_printer_setup();
                    }
                    SettingsAction::Back => {
                        if self.settings_return_screen == Screen::CodeEntry {
                            self.go_to_code_entry();
                        } else {
                            self.screen = self.settings_return_screen;
                        }
                    }
                },
                            });
                    });
            });
    }

    fn handle_error_action(&mut self, action: ErrorAction, ctx: &egui::Context) {
        self.error_state = None;
        match action {
            ErrorAction::RetryCode | ErrorAction::NewCode | ErrorAction::NextCustomer => {
                self.go_to_code_entry();
            }
            ErrorAction::CheckPrinter | ErrorAction::ChoosePrinter => {
                self.open_printer_setup();
            }
            ErrorAction::SignInAgain => {
                self.signed_in = false;
                self.conn_status = ConnectionStatus::Offline;
                self.sign_in_state.busy = false;
                self.sign_in_state.error = None;
                self.sign_in_state.zeroize_password();
                self.screen = Screen::SignIn;
            }
            ErrorAction::CloseApp => {
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
        }
    }
}

impl eframe::App for ShredPrintApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        if self.capture_exclusion_dirty {
            self.capture_exclusion_dirty = false;
            let _ = win32::set_capture_exclusion(frame, !self.demo_mode);
        }
        let ctx = ui.ctx().clone();
        self.drain_worker(&ctx);
        self.handle_global_shortcuts(&ctx);

        self.draw_demo_banner(ui);
        self.draw_top_bar(ui);
        self.draw_step_bar(ui);
        self.draw_footer(ui);
        self.draw_stage(ui, &ctx);

        self.schedule_repaints(&ctx);
    }

    fn on_exit(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.shutdown_and_join();
        }
    }
}

impl Drop for ShredPrintApp {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.shutdown_and_join();
        }
    }
}

fn draw_clickable_text_chip(
    ui: &mut Ui,
    id_salt: &str,
    text: &str,
    tooltip: Option<&str>,
) -> bool {
    let inner = Frame::new()
        .fill(theme::CARD)
        .stroke(Stroke::new(1.0, theme::LINE))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .font(FontId::proportional(15.0))
                    .color(theme::INK),
            );
        });
    let mut resp = ui.interact(
        inner.response.rect,
        ui.make_persistent_id(id_salt),
        Sense::click(),
    );
    if let Some(tip) = tooltip {
        resp = resp.on_hover_text(tip);
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        ui.painter().rect_stroke(
            inner.response.rect,
            CornerRadius::same(4),
            Stroke::new(1.0, theme::INK2),
            StrokeKind::Inside,
        );
    }
    resp.clicked()
}

fn draw_clickable_status_chip(
    ui: &mut Ui,
    text: &str,
    clickable: bool,
    tooltip: Option<&str>,
) -> bool {
    let sense = if clickable {
        Sense::click()
    } else {
        Sense::hover()
    };
    let inner = Frame::new()
        .fill(theme::CARD)
        .stroke(Stroke::new(1.0, theme::LINE))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .font(FontId::proportional(15.0))
                    .color(theme::INK),
            );
        });

    let mut resp = ui.interact(inner.response.rect, ui.make_persistent_id("printer_chip"), sense);
    if let Some(tip) = tooltip {
        resp = resp.on_hover_text(tip);
    }
    if clickable && resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        ui.painter().rect_stroke(
            inner.response.rect,
            CornerRadius::same(4),
            Stroke::new(1.0, theme::INK2),
            StrokeKind::Inside,
        );
    }
    clickable && resp.clicked()
}

fn paint_bottom_line(ui: &Ui, rect: Rect, color: Color32, width: f32) {
    let y = rect.max.y - width * 0.5;
    ui.painter()
        .line_segment([pos2(rect.min.x, y), pos2(rect.max.x, y)], Stroke::new(width, color));
}

fn paint_top_line(ui: &Ui, rect: Rect, color: Color32, width: f32) {
    let y = rect.min.y + width * 0.5;
    ui.painter()
        .line_segment([pos2(rect.min.x, y), pos2(rect.max.x, y)], Stroke::new(width, color));
}

fn compute_step_states(
    screen: Screen,
    awaiting_post_approval: bool,
    err_downloaded: bool,
    err_wiped: bool,
) -> [StepVisual; 5] {
    match screen {
        Screen::SignIn | Screen::PrinterSetup | Screen::Settings => [StepVisual::Future; 5],
        Screen::CodeEntry => [
            StepVisual::Current,
            StepVisual::Future,
            StepVisual::Future,
            StepVisual::Future,
            StepVisual::Future,
        ],
        Screen::Waiting => {
            if awaiting_post_approval {
                [
                    StepVisual::Done,
                    StepVisual::Done,
                    StepVisual::Current,
                    StepVisual::Future,
                    StepVisual::Future,
                ]
            } else {
                [
                    StepVisual::Done,
                    StepVisual::Current,
                    StepVisual::Future,
                    StepVisual::Future,
                    StepVisual::Future,
                ]
            }
        }
        Screen::Printing => [
            StepVisual::Done,
            StepVisual::Done,
            StepVisual::Done,
            StepVisual::Current,
            StepVisual::Future,
        ],
        Screen::Wiped => [StepVisual::Done; 5],
        Screen::Error => {
            if err_wiped {
                [
                    StepVisual::Done,
                    StepVisual::Done,
                    StepVisual::Done,
                    StepVisual::Future,
                    StepVisual::Done,
                ]
            } else if err_downloaded {
                [
                    StepVisual::Done,
                    StepVisual::Done,
                    StepVisual::Done,
                    StepVisual::Future,
                    StepVisual::Future,
                ]
            } else {
                [StepVisual::Future; 5]
            }
        }
    }
}

fn push_recent_job_capped(list: &mut Vec<RecentJob>, entry: RecentJob) {
    list.insert(0, entry);
    list.truncate(MAX_RECENT_JOBS);
}

/// Reads ONLY the kiosk username from environment variables or a local `.env` file.
///
/// SECURITY: Never reads, parses, stores, or returns `KIOSK_PASSWORD` or any secret.
fn read_env_username() -> Option<String> {
    for var in ["KIOSK_USERNAME", "ZEROTRACE_KIOSK_USERNAME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    for path in [".env", "../.env", "rust-kiosk/.env"] {
        if let Ok(content) = std::fs::read_to_string(path) {
            if let Some(username) = parse_env_username_content(&content) {
                return Some(username);
            }
        }
    }
    None
}

fn parse_env_username_content(content: &str) -> Option<String> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key != "KIOSK_USERNAME" && key != "ZEROTRACE_KIOSK_USERNAME" {
            continue;
        }
        let mut val = raw_val.trim();
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = &val[1..val.len() - 1];
        }
        let val = val.trim();
        if !val.is_empty() {
            return Some(val.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_env_username_extracts_only_username_and_ignores_password() {
        let sample = r#"
            # comment
            KIOSK_PASSWORD=should-never-be-returned
            export KIOSK_USERNAME="kiosk-counter-1"
        "#;
        assert_eq!(
            parse_env_username_content(sample),
            Some("kiosk-counter-1".to_owned())
        );

        let only_password = "KIOSK_PASSWORD=secret-only\n";
        assert_eq!(parse_env_username_content(only_password), None);

        let prefixed = "ZEROTRACE_KIOSK_USERNAME='kiosk-alt'\n";
        assert_eq!(
            parse_env_username_content(prefixed),
            Some("kiosk-alt".to_owned())
        );
    }

    #[test]
    fn recent_jobs_keeps_newest_five_only() {
        let mut list = Vec::new();
        for i in 0..7 {
            push_recent_job_capped(
                &mut list,
                RecentJob {
                    time_label: format!("11:0{i}"),
                    detail: format!("job {i}"),
                    result_label: "Printed".to_owned(),
                    is_ok: true,
                },
            );
        }
        assert_eq!(list.len(), 5);
        assert_eq!(list[0].detail, "job 6");
        assert_eq!(list[4].detail, "job 2");
    }

    #[test]
    fn step_states_follow_flow_order() {
        assert_eq!(
            compute_step_states(Screen::SignIn, false, false, false),
            [StepVisual::Future; 5]
        );
        assert_eq!(
            compute_step_states(Screen::PrinterSetup, false, false, false),
            [StepVisual::Future; 5]
        );
        assert_eq!(
            compute_step_states(Screen::CodeEntry, false, false, false),
            [
                StepVisual::Current,
                StepVisual::Future,
                StepVisual::Future,
                StepVisual::Future,
                StepVisual::Future
            ]
        );
        assert_eq!(
            compute_step_states(Screen::Waiting, false, false, false),
            [
                StepVisual::Done,
                StepVisual::Current,
                StepVisual::Future,
                StepVisual::Future,
                StepVisual::Future
            ]
        );
        assert_eq!(
            compute_step_states(Screen::Waiting, true, false, false),
            [
                StepVisual::Done,
                StepVisual::Done,
                StepVisual::Current,
                StepVisual::Future,
                StepVisual::Future
            ]
        );
        assert_eq!(
            compute_step_states(Screen::Printing, false, false, false),
            [
                StepVisual::Done,
                StepVisual::Done,
                StepVisual::Done,
                StepVisual::Current,
                StepVisual::Future
            ]
        );
        assert_eq!(
            compute_step_states(Screen::Wiped, false, false, false),
            [StepVisual::Done; 5]
        );
    }
}
