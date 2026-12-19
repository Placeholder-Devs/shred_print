//! Dedicated background worker thread for the Shred Print kiosk GUI.
//!
//! Owns the Tokio runtime, HTTP client, and Cognito token bundle strictly off the UI
//! thread. Security invariants:
//! - `CognitoTokens` (`id_token`, `access_token`, `refresh_token`) never leave this module
//!   and are zeroized on drop or replacement.
//! - Passwords are held in `Zeroizing<String>` and dropped immediately after
//!   [`sign_in_password`] returns.
//! - No tokens, passwords, or request bodies are ever logged or formatted in `Debug`.
//! - Cooperative cancellation works instantaneously from the UI thread via a shared
//!   `Arc<Mutex<Option<CancellationToken>>>`.

use std::fmt;
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc as tokio_mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::cognito::{
    refresh_tokens, sign_in_password, CognitoCredentials, CognitoError, CognitoTokens,
};
use crate::ipp::{probe_printer_with_plan_pinned, IppError, PrinterTlsMode};
use crate::kiosk_flow::{
    run_kiosk_session_with_events, KioskEvent, KioskFlowError, KioskSessionOptions, KioskStage,
};
use crate::pickup::PickupError;
use crate::types::{KioskConfig, PrinterInfo};

/// Proactive token refresh margin before expiration (5 minutes).
pub const TOKEN_REFRESH_MARGIN_SECS: u64 = 300;

/// Commands sent from the UI thread to the background worker thread.
pub enum WorkerCommand {
    SignIn {
        username: String,
        password: Zeroizing<String>,
    },
    Probe {
        uri: String,
        allow_local_mock_ipp: bool,
        pinned_cert_sha256: Option<String>,
    },
    StartJob {
        code: String,
        printer: PrinterInfo,
        allow_local_mock_ipp: bool,
        approval_timeout_secs: u64,
        pinned_cert_sha256: Option<String>,
    },
    Cancel,
    Shutdown,
}

impl fmt::Debug for WorkerCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SignIn { username, .. } => f
                .debug_struct("SignIn")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Probe {
                uri,
                allow_local_mock_ipp,
                pinned_cert_sha256,
            } => f
                .debug_struct("Probe")
                .field("uri", uri)
                .field("allow_local_mock_ipp", allow_local_mock_ipp)
                .field("pinned_cert_sha256", pinned_cert_sha256)
                .finish(),
            Self::StartJob {
                code,
                printer,
                allow_local_mock_ipp,
                approval_timeout_secs,
                pinned_cert_sha256,
            } => f
                .debug_struct("StartJob")
                .field("code", code)
                .field("printer", printer)
                .field("allow_local_mock_ipp", allow_local_mock_ipp)
                .field("approval_timeout_secs", approval_timeout_secs)
                .field("pinned_cert_sha256", pinned_cert_sha256)
                .finish(),
            Self::Cancel => f.write_str("Cancel"),
            Self::Shutdown => f.write_str("Shutdown"),
        }
    }
}

/// Messages sent from the background worker thread back to the UI thread.
///
/// SECURITY INVARIANT: Never contains `id_token`, `access_token`, `refresh_token`,
/// passwords, plaintext document bytes, `K_doc`, or X25519 private keys.
#[derive(Debug)]
pub enum WorkerMessage {
    SignedIn {
        kiosk_sub: String,
        expires_at_epoch: u64,
    },
    SignInFailed(CognitoError),
    TokenRefreshing,
    TokenRefreshed {
        expires_at_epoch: u64,
    },
    TokenRefreshFailed(CognitoError),
    ProbeOk {
        info: PrinterInfo,
        tls_mode: PrinterTlsMode,
        observed_cert_sha256: Option<String>,
    },
    ProbeFailed(IppError),
    JobEvent(KioskEvent),
    JobFinished,
}

/// Handle held by the UI thread to communicate with and control the worker thread.
pub struct WorkerHandle {
    cmd_tx: tokio_mpsc::UnboundedSender<WorkerCommand>,
    event_rx: mpsc::Receiver<WorkerMessage>,
    active_cancel: Arc<Mutex<Option<CancellationToken>>>,
    thread: Option<JoinHandle<()>>,
}

impl WorkerHandle {
    /// Spawns the dedicated background OS thread owning the Tokio runtime and Cognito tokens.
    pub fn spawn(ctx: egui::Context, config: KioskConfig) -> Self {
        let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::channel();
        let active_cancel: Arc<Mutex<Option<CancellationToken>>> = Arc::new(Mutex::new(None));
        let worker_cancel = Arc::clone(&active_cancel);

        let thread = thread::Builder::new()
            .name("shredprint-kiosk-worker".to_string())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("failed to build tokio runtime for kiosk worker");
                rt.block_on(worker_loop(cmd_rx, event_tx, ctx, config, worker_cancel));
            })
            .expect("failed to spawn kiosk worker thread");

        Self {
            cmd_tx,
            event_rx,
            active_cancel,
            thread: Some(thread),
        }
    }

    /// Sends a command to the worker thread. Returns `false` if the worker has exited.
    ///
    /// For [`WorkerCommand::Cancel`], also triggers the active job's cancellation token
    /// immediately on the caller thread so cancellation does not wait for the command loop.
    pub fn send(&self, cmd: WorkerCommand) -> bool {
        if matches!(&cmd, WorkerCommand::Cancel) {
            self.cancel_current();
        }
        self.cmd_tx.send(cmd).is_ok()
    }

    /// Non-blockingly polls for the next [`WorkerMessage`] from the worker thread.
    pub fn try_recv(&self) -> Option<WorkerMessage> {
        self.event_rx.try_recv().ok()
    }

    /// Immediately triggers cooperative cancellation on any in-flight job.
    pub fn cancel_current(&self) {
        let guard = self.active_cancel.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref token) = *guard {
            token.cancel();
        }
    }

    /// Cancels any active job, signals shutdown, and joins the worker OS thread cleanly.
    pub fn shutdown_and_join(mut self) {
        self.cancel_current();
        let _ = self.cmd_tx.send(WorkerCommand::Shutdown);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.cancel_current();
            let _ = self.cmd_tx.send(WorkerCommand::Shutdown);
        }
    }
}

/// Returns `true` when the token is already expired or its remaining lifetime is strictly
/// less than `margin_secs`.
pub fn token_needs_refresh(expires_at_epoch: u64, now_epoch: u64, margin_secs: u64) -> bool {
    if expires_at_epoch <= now_epoch {
        return true;
    }
    expires_at_epoch - now_epoch < margin_secs
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn emit(
    event_tx: &mpsc::Sender<WorkerMessage>,
    ctx: &egui::Context,
    msg: WorkerMessage,
) {
    if event_tx.send(msg).is_ok() {
        ctx.request_repaint();
    }
}

fn ensure_http_client(
    slot: &mut Option<reqwest::Client>,
) -> Result<&reqwest::Client, reqwest::Error> {
    if slot.is_none() {
        // Shared client for Cognito, API Gateway, and S3 (allows redirects).
        // IPP calls enforce no redirects independently inside `crate::ipp`.
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?;
        *slot = Some(client);
    }
    Ok(slot.as_ref().expect("client initialized above"))
}

struct CancelSlotGuard<'a> {
    slot: &'a Arc<Mutex<Option<CancellationToken>>>,
}

impl Drop for CancelSlotGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }
}

async fn worker_loop(
    mut cmd_rx: tokio_mpsc::UnboundedReceiver<WorkerCommand>,
    event_tx: mpsc::Sender<WorkerMessage>,
    ctx: egui::Context,
    config: KioskConfig,
    active_cancel: Arc<Mutex<Option<CancellationToken>>>,
) {
    let mut http_client: Option<reqwest::Client> = None;
    let mut tokens: Option<CognitoTokens> = None;

    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            WorkerCommand::SignIn { username, password } => {
                let creds = CognitoCredentials { username, password };
                let client = match ensure_http_client(&mut http_client) {
                    Ok(c) => c,
                    Err(err) => {
                        drop(creds);
                        emit(
                            &event_tx,
                            &ctx,
                            WorkerMessage::SignInFailed(CognitoError::Http(err)),
                        );
                        continue;
                    }
                };

                let res = sign_in_password(
                    client,
                    &config.cognito_endpoint,
                    &config.cognito_client_id,
                    &creds,
                )
                .await;
                // Immediately zeroize and drop password material after sign-in attempt.
                drop(creds);

                match res {
                    Ok(new_tokens) => {
                        let kiosk_sub = new_tokens.sub.clone();
                        let expires_at_epoch = new_tokens.expires_at_epoch;
                        tokens = Some(new_tokens);
                        emit(
                            &event_tx,
                            &ctx,
                            WorkerMessage::SignedIn {
                                kiosk_sub,
                                expires_at_epoch,
                            },
                        );
                    }
                    Err(err) => {
                        emit(&event_tx, &ctx, WorkerMessage::SignInFailed(err));
                    }
                }
            }

            WorkerCommand::Probe {
                uri,
                allow_local_mock_ipp,
                pinned_cert_sha256,
            } => {
                let client = match ensure_http_client(&mut http_client) {
                    Ok(c) => c,
                    Err(err) => {
                        emit(
                            &event_tx,
                            &ctx,
                            WorkerMessage::ProbeFailed(IppError::Http(err)),
                        );
                        continue;
                    }
                };

                match probe_printer_with_plan_pinned(
                    client,
                    &uri,
                    allow_local_mock_ipp,
                    pinned_cert_sha256.as_deref(),
                )
                .await
                {
                    Ok((info, plan)) => emit(
                        &event_tx,
                        &ctx,
                        WorkerMessage::ProbeOk {
                            info,
                            tls_mode: plan.tls_mode,
                            observed_cert_sha256: plan.observed_cert_sha256,
                        },
                    ),
                    Err(err) => emit(&event_tx, &ctx, WorkerMessage::ProbeFailed(err)),
                }
            }

            WorkerCommand::StartJob {
                code,
                printer,
                allow_local_mock_ipp,
                approval_timeout_secs,
                pinned_cert_sha256,
            } => {
                if tokens.is_none() {
                    emit(
                        &event_tx,
                        &ctx,
                        WorkerMessage::JobEvent(KioskEvent::Failed {
                            stage: KioskStage::Auth,
                            error: KioskFlowError::Cognito(CognitoError::NotAuthorized(
                                "kiosk is not signed in".to_string(),
                            )),
                            print_used_up: false,
                        }),
                    );
                    emit(&event_tx, &ctx, WorkerMessage::JobFinished);
                    continue;
                }

                let job_cancel = CancellationToken::new();
                {
                    let mut slot = active_cancel.lock().unwrap_or_else(|e| e.into_inner());
                    *slot = Some(job_cancel.clone());
                }
                let cancel_guard = CancelSlotGuard {
                    slot: &active_cancel,
                };

                let client = match ensure_http_client(&mut http_client) {
                    Ok(c) => c,
                    Err(err) => {
                        drop(cancel_guard);
                        emit(
                            &event_tx,
                            &ctx,
                            WorkerMessage::JobEvent(KioskEvent::Failed {
                                stage: KioskStage::Auth,
                                error: KioskFlowError::Pickup(PickupError::Http(err)),
                                print_used_up: false,
                            }),
                        );
                        emit(&event_tx, &ctx, WorkerMessage::JobFinished);
                        continue;
                    }
                };

                let now = now_epoch_secs();
                let refresh_token_opt = tokens.as_ref().and_then(|t| {
                    if token_needs_refresh(t.expires_at_epoch, now, TOKEN_REFRESH_MARGIN_SECS) {
                        t.refresh_token
                            .as_ref()
                            .map(|rt| Zeroizing::new(rt.as_str().to_string()))
                    } else {
                        None
                    }
                });

                if let Some(refresh_tok) = refresh_token_opt {
                    emit(&event_tx, &ctx, WorkerMessage::TokenRefreshing);
                    let refresh_outcome = tokio::select! {
                        biased;
                        _ = job_cancel.cancelled() => None,
                        res = refresh_tokens(
                            client,
                            &config.cognito_endpoint,
                            &config.cognito_client_id,
                            refresh_tok.as_str(),
                        ) => Some(res),
                    };
                    drop(refresh_tok);

                    let Some(refresh_res) = refresh_outcome else {
                        drop(cancel_guard);
                        emit(
                            &event_tx,
                            &ctx,
                            WorkerMessage::JobEvent(KioskEvent::Failed {
                                stage: KioskStage::Auth,
                                error: KioskFlowError::Cancelled,
                                print_used_up: false,
                            }),
                        );
                        emit(&event_tx, &ctx, WorkerMessage::JobFinished);
                        continue;
                    };

                    match refresh_res {
                        Ok(refreshed) => {
                            let expires_at_epoch = refreshed.expires_at_epoch;
                            tokens = Some(refreshed);
                            emit(
                                &event_tx,
                                &ctx,
                                WorkerMessage::TokenRefreshed { expires_at_epoch },
                            );
                        }
                        Err(err) => {
                            drop(cancel_guard);
                            emit(&event_tx, &ctx, WorkerMessage::TokenRefreshFailed(err));
                            emit(&event_tx, &ctx, WorkerMessage::JobFinished);
                            continue;
                        }
                    }
                }

                if job_cancel.is_cancelled() {
                    drop(cancel_guard);
                    emit(
                        &event_tx,
                        &ctx,
                        WorkerMessage::JobEvent(KioskEvent::Failed {
                            stage: KioskStage::Auth,
                            error: KioskFlowError::Cancelled,
                            print_used_up: false,
                        }),
                    );
                    emit(&event_tx, &ctx, WorkerMessage::JobFinished);
                    continue;
                }

                let active_tokens = tokens
                    .as_ref()
                    .expect("tokens verified present before job execution");

                let opts = KioskSessionOptions {
                    code,
                    printer_uri: printer.uri.clone(),
                    credentials_file: None,
                    allow_local_mock_ipp,
                    allow_unknown_printer: false,
                    use_color: false,
                    approval_timeout_secs,
                };

                let mut job_config = config.clone();
                job_config.pinned_printer_cert_sha256 = pinned_cert_sha256;

                let result = run_kiosk_session_with_events(
                    client,
                    &job_config,
                    &opts,
                    active_tokens,
                    Some(&printer),
                    job_cancel,
                    |ev| {
                        emit(&event_tx, &ctx, WorkerMessage::JobEvent(ev));
                    },
                )
                .await;

                if let Err(failure) = result {
                    emit(
                        &event_tx,
                        &ctx,
                        WorkerMessage::JobEvent(failure.into_failed_event()),
                    );
                }

                drop(cancel_guard);
                emit(&event_tx, &ctx, WorkerMessage::JobFinished);
            }

            WorkerCommand::Cancel => {
                let guard = active_cancel.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref token) = *guard {
                    token.cancel();
                }
            }

            WorkerCommand::Shutdown => {
                break;
            }
        }
    }

    drop(tokens);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_needs_refresh_respects_margin_boundary() {
        let now = 1_000;
        assert!(!token_needs_refresh(
            now + TOKEN_REFRESH_MARGIN_SECS + 1,
            now,
            TOKEN_REFRESH_MARGIN_SECS
        ));
        assert!(!token_needs_refresh(
            now + TOKEN_REFRESH_MARGIN_SECS,
            now,
            TOKEN_REFRESH_MARGIN_SECS
        ));
        assert!(token_needs_refresh(
            now + TOKEN_REFRESH_MARGIN_SECS - 1,
            now,
            TOKEN_REFRESH_MARGIN_SECS
        ));
    }

    #[test]
    fn token_needs_refresh_true_when_expired_or_at_expiry() {
        assert!(token_needs_refresh(1_000, 1_000, TOKEN_REFRESH_MARGIN_SECS));
        assert!(token_needs_refresh(999, 1_000, TOKEN_REFRESH_MARGIN_SECS));
        assert!(token_needs_refresh(1_000, 1_000, 0));
        assert!(token_needs_refresh(999, 1_000, 0));
        assert!(!token_needs_refresh(1_001, 1_000, 0));
    }

    #[test]
    fn token_needs_refresh_handles_u64_max_without_overflow() {
        assert!(!token_needs_refresh(u64::MAX, 0, TOKEN_REFRESH_MARGIN_SECS));
        assert!(token_needs_refresh(
            u64::MAX,
            u64::MAX - 10,
            TOKEN_REFRESH_MARGIN_SECS
        ));
        assert!(token_needs_refresh(
            u64::MAX,
            u64::MAX,
            TOKEN_REFRESH_MARGIN_SECS
        ));
    }

    #[test]
    fn worker_command_debug_redacts_password() {
        let cmd = WorkerCommand::SignIn {
            username: "kiosk-user".to_string(),
            password: Zeroizing::new("SuperSecret!Pass123".to_string()),
        };
        let rendered = format!("{cmd:?}");
        assert!(rendered.contains("kiosk-user"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("SuperSecret!Pass123"));
    }
}
