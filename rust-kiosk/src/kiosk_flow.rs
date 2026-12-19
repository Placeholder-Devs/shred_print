//! End-to-end Shred Print (ZeroTrace) kiosk session orchestrator.
//!
//! Chains Cognito sign-in, IPP port 631 probe, ephemeral X25519 keygen in locked RAM,
//! WebSocket pairing (`pair`, `kiosk-pubkey`, `key.relayed`), HTTP pickup + in-RAM S3
//! download, KWRAP-v1 unwrap + AES-256-GCM decrypt, IPP `Print-Job` (`copies=1`),
//! volatile `0x00` wipe, hex-dump panel rendering, and WS `wipe-attestation`.

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::cognito::{load_credentials, sign_in_password, CognitoError, CognitoTokens};
use crate::ipp::{
    detect_document_format, determine_printer_tls_mode, print_locked_buffer_with_plan,
    probe_printer_with_plan_pinned, resolve_ipp_http_url, IppError, PrintJobResult, PrintOptions,
    PrintPlan,
};
use crate::kwrap::{KioskKeypair, KwrapError};
use crate::pickup::{
    download_ephemeral_ciphertext, request_pickup, unwrap_and_decrypt_in_ram, PickupError,
};
use crate::types::{KioskConfig, PreWipeView, PrinterClass, PrinterInfo, WipeTelemetry};
use crate::wipe_panel::{render_pre_wipe_panel, render_wipe_panel};
use crate::ws_client::{KioskWsClient, WsError};

/// Stage in the kiosk session pipeline where an event or failure occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KioskStage {
    Validation,
    Auth,
    PrinterProbe,
    Keygen,
    Connect,
    Pair,
    Pubkey,
    WaitingForApproval,
    Pickup,
    Download,
    Decrypt,
    Print,
    Wipe,
    Attestation,
}

impl KioskStage {
    /// Short lowercase identifier for technical error lines.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Validation => "validation",
            Self::Auth => "auth",
            Self::PrinterProbe => "printer_probe",
            Self::Keygen => "keygen",
            Self::Connect => "connect",
            Self::Pair => "pair",
            Self::Pubkey => "pubkey",
            Self::WaitingForApproval => "approval_wait",
            Self::Pickup => "pickup",
            Self::Download => "download",
            Self::Decrypt => "decrypt",
            Self::Print => "print",
            Self::Wipe => "wipe",
            Self::Attestation => "attestation",
        }
    }
}

/// Errors produced by the end-to-end kiosk runtime.
#[derive(Debug, Error)]
pub enum KioskFlowError {
    #[error("release code must not be empty")]
    EmptyCode,

    #[error("session cancelled by operator")]
    Cancelled,

    #[error("pickup response session_id '{actual}' does not match paired session '{expected}'")]
    SessionMismatch { expected: String, actual: String },

    #[error("volatile memory wipe verification failed ({non_zero_remaining} non-zero bytes remaining)")]
    WipeVerificationFailed { non_zero_remaining: usize },

    #[error(transparent)]
    Cognito(#[from] CognitoError),

    #[error(transparent)]
    Ws(#[from] WsError),

    #[error(transparent)]
    Pickup(#[from] PickupError),

    #[error(transparent)]
    Ipp(#[from] IppError),

    #[error(transparent)]
    Kwrap(#[from] KwrapError),
}

/// Typed progress and completion events emitted by [`run_kiosk_session_with_events`].
///
/// SECURITY INVARIANT: No variant may contain plaintext document bytes, `K_doc`,
/// `wrapped_key_b64`, or X25519 private keys.
#[derive(Debug)]
pub enum KioskEvent {
    Paired {
        session_id: String,
    },
    PubkeySent {
        key_pinned: bool,
        sas: String,
    },
    WaitingForApproval {
        timeout: Duration,
    },
    Approved,
    KeyRelayed,
    PickedUp,
    Downloaded {
        bytes: usize,
    },
    PageEstimate(Option<usize>),
    Decrypted(PreWipeView),
    Printed(PrintJobResult),
    Wiped(WipeTelemetry),
    AttestationSent(bool),
    Failed {
        stage: KioskStage,
        error: KioskFlowError,
        print_used_up: bool,
    },
}

/// Structured failure returned alongside [`KioskStage`] and whether the single-use print was consumed.
#[derive(Debug)]
pub struct KioskJobFailure {
    pub stage: KioskStage,
    pub error: KioskFlowError,
    pub print_used_up: bool,
}

impl KioskJobFailure {
    pub fn into_failed_event(self) -> KioskEvent {
        KioskEvent::Failed {
            stage: self.stage,
            error: self.error,
            print_used_up: self.print_used_up,
        }
    }
}

/// Per-run options for [`run_kiosk_session`].
#[derive(Debug, Clone)]
pub struct KioskSessionOptions {
    pub code: String,
    pub printer_uri: String,
    pub credentials_file: Option<PathBuf>,
    pub allow_local_mock_ipp: bool,
    pub allow_unknown_printer: bool,
    pub use_color: bool,
    pub approval_timeout_secs: u64,
}

/// Completed session summary and rendered judge-safe panels.
#[derive(Debug, Clone)]
pub struct KioskSessionOutcome {
    pub session_id: String,
    pub kiosk_id: String,
    pub printer: PrinterInfo,
    pub print_result: PrintJobResult,
    pub telemetry: WipeTelemetry,
    pub attestation_sent: bool,
    pub pre_wipe_panel: String,
    pub wipe_panel: String,
}

/// Builds a reusable HTTPS/HTTP client for Cognito, API Gateway, and S3.
///
/// IPP calls enforce no redirects independently inside `crate::ipp` so S3
/// presigned GET redirects remain unaffected.
pub fn build_http_client() -> Result<reqwest::Client, KioskFlowError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| KioskFlowError::Pickup(PickupError::Http(e)))
}

async fn probe_or_fallback_printer(
    http: &reqwest::Client,
    printer_uri: &str,
    allow_local_mock_ipp: bool,
    allow_unknown_printer: bool,
    pinned_cert_sha256: Option<&str>,
) -> Result<(PrinterInfo, PrintPlan), KioskFlowError> {
    // Always enforce the printer allowlist/URI rules first; never fall back on rejected targets.
    let (_, canonical_ipp_uri) = resolve_ipp_http_url(printer_uri, allow_local_mock_ipp)?;
    match probe_printer_with_plan_pinned(
        http,
        printer_uri,
        allow_local_mock_ipp,
        pinned_cert_sha256,
    )
    .await
    {
        Ok(pair) => Ok(pair),
        Err(err) => {
            if allow_unknown_printer
                && !matches!(
                    err,
                    IppError::Allowlist(_)
                        | IppError::InvalidUri { .. }
                        | IppError::CertPinMismatch { .. }
                )
            {
                let mut plan = PrintPlan::default();
                plan.pinned_cert_sha256 = pinned_cert_sha256.map(str::to_string);
                plan.tls_mode = determine_printer_tls_mode(&canonical_ipp_uri, pinned_cert_sha256);
                Ok((
                    PrinterInfo {
                        name: canonical_ipp_uri.clone(),
                        class: PrinterClass::Unknown,
                        uri: canonical_ipp_uri,
                        make_and_model: None,
                        supported_formats: Vec::new(),
                    },
                    plan,
                ))
            } else {
                Err(err.into())
            }
        }
    }
}

/// Runs a full end-to-end single-use print session using pre-authenticated `tokens`,
/// emitting typed [`KioskEvent`]s and supporting cooperative cancellation via `cancel`.
///
/// Always enforces the printer allowlist and guarantees that `KioskKeypair`, `K_doc`,
/// ciphertext, and plaintext are wiped on every exit path (including cancel and errors).
///
/// Progress events (`Paired` through `AttestationSent`, including `Wiped` on post-decrypt
/// failure) are emitted directly to `on_event`. On error, returns [`KioskJobFailure`] so
/// callers can emit `failure.into_failed_event()` or inspect the stage/error directly.
#[allow(clippy::too_many_arguments)]
pub async fn run_kiosk_session_with_events<F>(
    http: &reqwest::Client,
    config: &KioskConfig,
    opts: &KioskSessionOptions,
    tokens: &CognitoTokens,
    pre_probed_printer: Option<&PrinterInfo>,
    cancel: CancellationToken,
    mut on_event: F,
) -> Result<KioskSessionOutcome, KioskJobFailure>
where
    F: FnMut(KioskEvent),
{
    let normalized_code = opts.code.trim().to_ascii_uppercase();
    if normalized_code.is_empty() {
        return Err(KioskJobFailure {
            stage: KioskStage::Validation,
            error: KioskFlowError::EmptyCode,
            print_used_up: false,
        });
    }

    let kiosk_id = tokens.sub.clone();

    // 1. Validate allowlist always; reuse pre-probed info when supplied, otherwise probe now.
    //    Either way the print plan (encrypted endpoint, in-RAM raster) is read from the printer
    //    here, before the pickup code is used up.
    let pinned_cert = config.pinned_printer_cert_sha256.as_deref();
    let (printer, plan) = match pre_probed_printer {
        Some(info) => {
            if let Err(err) = resolve_ipp_http_url(&opts.printer_uri, opts.allow_local_mock_ipp) {
                return Err(KioskJobFailure {
                    stage: KioskStage::PrinterProbe,
                    error: err.into(),
                    print_used_up: false,
                });
            }
            // Refresh the print plan (encrypted endpoint, pin check, in-RAM raster) before
            // the pickup code is used up. A certificate pin mismatch MUST hard-fail.
            let plan = match probe_printer_with_plan_pinned(
                http,
                &opts.printer_uri,
                opts.allow_local_mock_ipp,
                pinned_cert,
            )
            .await
            {
                Ok((_, plan)) => plan,
                Err(err @ IppError::CertPinMismatch { .. }) => {
                    return Err(KioskJobFailure {
                        stage: KioskStage::PrinterProbe,
                        error: err.into(),
                        print_used_up: false,
                    });
                }
                Err(_) => {
                    let mut fallback = PrintPlan::default();
                    fallback.pinned_cert_sha256 = pinned_cert.map(str::to_string);
                    fallback.tls_mode = determine_printer_tls_mode(&opts.printer_uri, pinned_cert);
                    fallback
                }
            };
            (info.clone(), plan)
        }
        None => match probe_or_fallback_printer(
            http,
            &opts.printer_uri,
            opts.allow_local_mock_ipp,
            opts.allow_unknown_printer,
            pinned_cert,
        )
        .await
        {
            Ok(info) => info,
            Err(error) => {
                return Err(KioskJobFailure {
                    stage: KioskStage::PrinterProbe,
                    error,
                    print_used_up: false,
                });
            }
        },
    };

    if cancel.is_cancelled() {
        return Err(KioskJobFailure {
            stage: KioskStage::Keygen,
            error: KioskFlowError::Cancelled,
            print_used_up: false,
        });
    }

    // 2. Generate ephemeral X25519 keypair in locked RAM.
    let mut keypair = match KioskKeypair::generate() {
        Ok(kp) => kp,
        Err(err) => {
            return Err(KioskJobFailure {
                stage: KioskStage::Keygen,
                error: err.into(),
                print_used_up: false,
            });
        }
    };
    let key_pinned = keypair.key_pinned();

    // 3. Connect WebSocket with ACCESS token (`?role=kiosk&token=...`).
    let mut ws = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            keypair.wipe_secret();
            return Err(KioskJobFailure {
                stage: KioskStage::Connect,
                error: KioskFlowError::Cancelled,
                print_used_up: false,
            });
        }
        res = KioskWsClient::connect(&config.ws_url, tokens.access_token.as_str()) => match res {
            Ok(client) => client,
            Err(err) => {
                keypair.wipe_secret();
                return Err(KioskJobFailure {
                    stage: KioskStage::Connect,
                    error: err.into(),
                    print_used_up: false,
                });
            }
        }
    };

    // 4. Pair with the release code as kiosk_id = sub.
    let paired = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            keypair.wipe_secret();
            let _ = ws.close().await;
            return Err(KioskJobFailure {
                stage: KioskStage::Pair,
                error: KioskFlowError::Cancelled,
                print_used_up: false,
            });
        }
        res = ws.pair(&normalized_code, &kiosk_id) => match res {
            Ok(p) => p,
            Err(err) => {
                keypair.wipe_secret();
                let _ = ws.close().await;
                return Err(KioskJobFailure {
                    stage: KioskStage::Pair,
                    error: err.into(),
                    print_used_up: false,
                });
            }
        }
    };
    on_event(KioskEvent::Paired {
        session_id: paired.session_id.clone(),
    });

    // 5. Publish pk_kiosk_b64 + printer class/name + printer_tls_mode to owner, and derive SAS.
    let pk_b64 = keypair.public_key_b64();
    let sas = keypair.sas(&paired.session_id);
    let pubkey_res = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            keypair.wipe_secret();
            let _ = ws.close().await;
            return Err(KioskJobFailure {
                stage: KioskStage::Pubkey,
                error: KioskFlowError::Cancelled,
                print_used_up: false,
            });
        }
        res = ws.send_kiosk_pubkey_with_tls(&pk_b64, &printer, Some(plan.tls_mode)) => res,
    };
    if let Err(err) = pubkey_res {
        keypair.wipe_secret();
        let _ = ws.close().await;
        return Err(KioskJobFailure {
            stage: KioskStage::Pubkey,
            error: err.into(),
            print_used_up: false,
        });
    }
    on_event(KioskEvent::PubkeySent { key_pinned, sas });

    let timeout = Duration::from_secs(opts.approval_timeout_secs);
    on_event(KioskEvent::WaitingForApproval { timeout });

    // 6. Wait for owner approval & KWRAP-v1 key.relayed (wipe keypair immediately on cancel/deny/timeout/err).
    let relayed_key = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            keypair.wipe_secret();
            let _ = ws.close().await;
            return Err(KioskJobFailure {
                stage: KioskStage::WaitingForApproval,
                error: KioskFlowError::Cancelled,
                print_used_up: false,
            });
        }
        res = ws.wait_for_key_relay(&paired.session_id, timeout, |status| {
            if status == "session.approved" {
                on_event(KioskEvent::Approved);
            }
        }) => match res {
            Ok(relayed) => relayed,
            Err(err) => {
                keypair.wipe_secret();
                let _ = ws.close().await;
                return Err(KioskJobFailure {
                    stage: KioskStage::WaitingForApproval,
                    error: err.into(),
                    print_used_up: false,
                });
            }
        }
    };
    on_event(KioskEvent::KeyRelayed);

    // Never burn the single-use code if the operator cancelled just as the key arrived.
    if cancel.is_cancelled() {
        drop(relayed_key);
        keypair.wipe_secret();
        let _ = ws.close().await;
        return Err(KioskJobFailure {
            stage: KioskStage::Pickup,
            error: KioskFlowError::Cancelled,
            print_used_up: false,
        });
    }

    // 7. HTTP pickup with Cognito ID token (`Authorization: Bearer <IdToken>`).
    let pickup_resp = match request_pickup(
        http,
        &config.http_base_url,
        tokens.id_token.as_str(),
        &normalized_code,
        &kiosk_id,
    )
    .await
    {
        Ok(resp) => resp,
        Err(err) => {
            drop(relayed_key);
            keypair.wipe_secret();
            let _ = ws.close().await;
            return Err(KioskJobFailure {
                stage: KioskStage::Pickup,
                error: err.into(),
                print_used_up: false,
            });
        }
    };
    // Pickup returned 200: the single-use print pass is now consumed.
    on_event(KioskEvent::PickedUp);

    if pickup_resp.session_id != paired.session_id {
        drop(relayed_key);
        keypair.wipe_secret();
        let _ = ws.close().await;
        return Err(KioskJobFailure {
            stage: KioskStage::Pickup,
            error: KioskFlowError::SessionMismatch {
                expected: paired.session_id,
                actual: pickup_resp.session_id,
            },
            print_used_up: true,
        });
    }

    // 8. Stream encrypted `.zt` envelope directly into RAM (zero disk writes).
    let mut ciphertext = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            drop(relayed_key);
            keypair.wipe_secret();
            let _ = ws.close().await;
            return Err(KioskJobFailure {
                stage: KioskStage::Download,
                error: KioskFlowError::Cancelled,
                print_used_up: true,
            });
        }
        res = download_ephemeral_ciphertext(
            http,
            &pickup_resp.ephemeral_get_url,
            config.max_document_bytes,
        ) => match res {
            Ok(buf) => buf,
            Err(err) => {
                drop(relayed_key);
                keypair.wipe_secret();
                let _ = ws.close().await;
                return Err(KioskJobFailure {
                    stage: KioskStage::Download,
                    error: err.into(),
                    print_used_up: true,
                });
            }
        }
    };
    on_event(KioskEvent::Downloaded {
        bytes: ciphertext.len(),
    });

    // 9. Unwrap K_doc and decrypt document into locked RAM (wipes k_doc & ciphertext immediately).
    let mut job = match unwrap_and_decrypt_in_ram(
        &mut keypair,
        &relayed_key.wrapped_key_b64,
        &paired.session_id,
        &mut ciphertext,
    ) {
        Ok(job) => job,
        Err(err) => {
            drop(relayed_key);
            let _ = ws.close().await;
            return Err(KioskJobFailure {
                stage: KioskStage::Decrypt,
                error: err.into(),
                print_used_up: true,
            });
        }
    };
    drop(relayed_key);

    // 10. Build redacted pre-wipe RAM telemetry view (zero plaintext, zero keys).
    let document_format = detect_document_format(job.plaintext().as_slice()).to_string();
    let page_estimate = crate::pdf_meta::estimate_pdf_pages(job.plaintext().as_slice());
    let pre_view = PreWipeView {
        session_id: paired.session_id.clone(),
        kiosk_id: kiosk_id.clone(),
        buffer_addr_hex: job.buffer_addr_hex().to_string(),
        byte_len: job.byte_len(),
        key_pinned: job.key_pinned(),
        buffer_pinned: job.buffer_pinned(),
        sha256_hex: job.sha256_hex().to_string(),
        printer_name: printer.name.clone(),
        printer_class: printer.class,
        document_format,
    };
    let pre_wipe_panel = render_pre_wipe_panel(&pre_view, opts.use_color);
    on_event(KioskEvent::PageEstimate(page_estimate));
    on_event(KioskEvent::Decrypted(pre_view));

    // 11. Stream locked buffer over IPP (hardcoded copies=1, zero spool files): images are
    //     rendered to PWG Raster in locked RAM and the link is TLS when the printer offers it.
    let print_res = print_locked_buffer_with_plan(
        http,
        &opts.printer_uri,
        job.plaintext(),
        opts.allow_local_mock_ipp,
        PrintOptions::default(),
        &plan,
    )
    .await;

    // 12. CRITICAL: Immediately wipe plaintext + keypair via volatile reads even if IPP failed!
    let telemetry = job.wipe_and_build_telemetry(&mut keypair, &paired.session_id, &kiosk_id);
    on_event(KioskEvent::Wiped(telemetry.clone()));

    let print_result = match print_res {
        Ok(res) => res,
        Err(err) => {
            let _ = ws.close().await;
            return Err(KioskJobFailure {
                stage: KioskStage::Print,
                error: err.into(),
                print_used_up: true,
            });
        }
    };
    on_event(KioskEvent::Printed(print_result.clone()));

    // 13. Send WS wipe-attestation with honest pin telemetry & plaintext sha256_hex.
    let attestation_sent = ws.send_wipe_attestation(&telemetry).await.is_ok();
    on_event(KioskEvent::AttestationSent(attestation_sent));
    let wipe_panel = render_wipe_panel(&telemetry, Some(attestation_sent), opts.use_color);
    let _ = ws.close().await;

    if !telemetry.verified_zero {
        return Err(KioskJobFailure {
            stage: KioskStage::Wipe,
            error: KioskFlowError::WipeVerificationFailed {
                non_zero_remaining: telemetry.non_zero_remaining,
            },
            print_used_up: true,
        });
    }

    Ok(KioskSessionOutcome {
        session_id: paired.session_id,
        kiosk_id,
        printer,
        print_result,
        telemetry,
        attestation_sent,
        pre_wipe_panel,
        wipe_panel,
    })
}

/// Runs a full end-to-end single-use print session, writing live status and panels to stdout.
pub async fn run_kiosk_session(
    config: &KioskConfig,
    opts: &KioskSessionOptions,
) -> Result<KioskSessionOutcome, KioskFlowError> {
    let mut stdout = std::io::stdout();
    run_kiosk_session_with_output(config, opts, &mut stdout).await
}

/// Runs a full end-to-end single-use print session, writing status and panels to `out`.
///
/// Guarantees that `KioskKeypair`, `K_doc`, ciphertext, and plaintext are wiped on
/// every exit path (deny, timeout, pickup error, decrypt error, or IPP error).
pub async fn run_kiosk_session_with_output<W: Write>(
    config: &KioskConfig,
    opts: &KioskSessionOptions,
    out: &mut W,
) -> Result<KioskSessionOutcome, KioskFlowError> {
    let normalized_code = opts.code.trim().to_ascii_uppercase();
    if normalized_code.is_empty() {
        return Err(KioskFlowError::EmptyCode);
    }

    let http = build_http_client()?;

    // 1. Authenticate kiosk via Cognito USER_PASSWORD_AUTH (kiosk_id = sub).
    let creds = load_credentials(opts.credentials_file.as_deref())?;
    let tokens = sign_in_password(
        &http,
        &config.cognito_endpoint,
        &config.cognito_client_id,
        &creds,
    )
    .await?;
    drop(creds);
    let _ = writeln!(out, "KIOSK_SUB={}", tokens.sub);

    // 2. Probe IPP printer on port 631 (allowlist & optional TLS pin enforced).
    let (printer, _plan) = probe_or_fallback_printer(
        &http,
        &opts.printer_uri,
        opts.allow_local_mock_ipp,
        opts.allow_unknown_printer,
        config.pinned_printer_cert_sha256.as_deref(),
    )
    .await?;
    let _ = writeln!(
        out,
        "PRINTER_PROBED={} ({})",
        printer.name,
        printer.class.as_wire_str()
    );

    let mut latest_telemetry: Option<WipeTelemetry> = None;
    let use_color = opts.use_color;
    let res = run_kiosk_session_with_events(
        &http,
        config,
        opts,
        &tokens,
        Some(&printer),
        CancellationToken::new(),
        |event| match event {
            KioskEvent::Paired { session_id } => {
                let _ = writeln!(out, "SESSION_PAIRED={session_id}");
            }
            KioskEvent::PubkeySent { key_pinned, sas } => {
                let _ = writeln!(out, "KEYPAIR_READY=true KEY_PINNED={key_pinned} SAS={sas}");
            }
            KioskEvent::WaitingForApproval { timeout } => {
                let _ = writeln!(out, "WAITING_FOR_APPROVAL timeout={}s", timeout.as_secs());
                let _ = out.flush();
            }
            KioskEvent::Approved => {
                let _ = writeln!(out, "WS_STATUS=session.approved");
                let _ = out.flush();
            }
            KioskEvent::Decrypted(pre_view) => {
                let pre_wipe_panel = render_pre_wipe_panel(&pre_view, use_color);
                let _ = writeln!(out, "{pre_wipe_panel}");
                let _ = out.flush();
            }
            KioskEvent::Wiped(telemetry) => {
                latest_telemetry = Some(telemetry);
            }
            KioskEvent::AttestationSent(sent) => {
                if let Some(ref telemetry) = latest_telemetry {
                    let panel = render_wipe_panel(telemetry, Some(sent), use_color);
                    let _ = writeln!(out, "{panel}");
                    let _ = out.flush();
                }
            }
            KioskEvent::KeyRelayed
            | KioskEvent::PickedUp
            | KioskEvent::Downloaded { .. }
            | KioskEvent::PageEstimate(_)
            | KioskEvent::Printed(_)
            | KioskEvent::Failed { .. } => {}
        },
    )
    .await;

    match res {
        Ok(outcome) => Ok(outcome),
        Err(failure) => {
            if matches!(failure.stage, KioskStage::Print) {
                if let Some(ref telemetry) = latest_telemetry {
                    let panel = render_wipe_panel(telemetry, None, use_color);
                    let _ = writeln!(out, "{panel}");
                    let _ = out.flush();
                }
            }
            Err(failure.error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ws_client::redact_sensitive;
    use zeroize::Zeroizing;

    #[test]
    fn redact_sensitive_strips_query_token_and_bearer() {
        let raw = "failed GET wss://x.test/prod?role=kiosk&token=secret.jwt.here Authorization: Bearer eyJhbGciOi.abc.def end";
        let redacted = redact_sensitive(raw);
        assert!(!redacted.contains("secret.jwt.here"));
        assert!(!redacted.contains("eyJhbGciOi.abc.def"));
        assert!(redacted.contains("token=[REDACTED]"));
        assert!(redacted.contains("Bearer [REDACTED]"));
    }

    #[tokio::test]
    async fn cancelled_token_aborts_before_keygen_or_network() {
        let http = build_http_client().expect("http client");
        let config = KioskConfig::default();
        let opts = KioskSessionOptions {
            code: "ZT9K2M4P".to_string(),
            printer_uri: "ipp://192.168.1.50/ipp/print".to_string(),
            credentials_file: None,
            allow_local_mock_ipp: false,
            allow_unknown_printer: false,
            use_color: false,
            approval_timeout_secs: 5,
        };
        let tokens = CognitoTokens {
            id_token: Zeroizing::new("id".to_string()),
            access_token: Zeroizing::new("access".to_string()),
            refresh_token: None,
            sub: "kiosk-sub".to_string(),
            expires_at_epoch: u64::MAX,
        };
        let printer = PrinterInfo {
            name: "HP LaserJet".to_string(),
            class: PrinterClass::DirectRamOnlyIpp,
            uri: "ipp://192.168.1.50:631/ipp/print".to_string(),
            make_and_model: None,
            supported_formats: vec!["application/pdf".to_string()],
        };
        let cancel = CancellationToken::new();
        cancel.cancel();

        let err = run_kiosk_session_with_events(
            &http,
            &config,
            &opts,
            &tokens,
            Some(&printer),
            cancel,
            |_| {},
        )
        .await
        .expect_err("pre-cancelled session must fail");

        assert!(matches!(err.error, KioskFlowError::Cancelled));
        assert!(!err.print_used_up);
        assert_eq!(err.stage, KioskStage::Keygen);
    }
}
