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

use crate::cognito::{load_credentials, sign_in_password, CognitoError};
use crate::ipp::{
    detect_document_format, print_locked_buffer, probe_printer, resolve_ipp_http_url, IppError,
    PrintJobResult,
};
use crate::kwrap::{KioskKeypair, KwrapError};
use crate::pickup::{
    download_ephemeral_ciphertext, request_pickup, unwrap_and_decrypt_in_ram, PickupError,
};
use crate::types::{KioskConfig, PreWipeView, PrinterClass, PrinterInfo, WipeTelemetry};
use crate::wipe_panel::{render_pre_wipe_panel, render_wipe_panel};
use crate::ws_client::{KioskWsClient, WsError};

/// Errors produced by the end-to-end kiosk runtime.
#[derive(Debug, Error)]
pub enum KioskFlowError {
    #[error("release code must not be empty")]
    EmptyCode,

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

/// Builds a reusable HTTPS/HTTP client for Cognito, API Gateway, S3, and IPP.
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
) -> Result<PrinterInfo, KioskFlowError> {
    // Always enforce the printer allowlist/URI rules first; never fall back on rejected targets.
    let (_, canonical_ipp_uri) = resolve_ipp_http_url(printer_uri, allow_local_mock_ipp)?;
    match probe_printer(http, printer_uri, allow_local_mock_ipp).await {
        Ok(info) => Ok(info),
        Err(err) => {
            if allow_unknown_printer
                && !matches!(err, IppError::Allowlist(_) | IppError::InvalidUri { .. })
            {
                Ok(PrinterInfo {
                    name: canonical_ipp_uri.clone(),
                    class: PrinterClass::Unknown,
                    uri: canonical_ipp_uri,
                    make_and_model: None,
                    supported_formats: Vec::new(),
                })
            } else {
                Err(err.into())
            }
        }
    }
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
    let kiosk_id = tokens.sub.clone();
    let _ = writeln!(out, "KIOSK_SUB={kiosk_id}");

    // 2. Probe IPP printer on port 631 (allowlist enforced).
    let printer = probe_or_fallback_printer(
        &http,
        &opts.printer_uri,
        opts.allow_local_mock_ipp,
        opts.allow_unknown_printer,
    )
    .await?;
    let _ = writeln!(
        out,
        "PRINTER_PROBED={} ({})",
        printer.name,
        printer.class.as_wire_str()
    );

    // 3. Generate ephemeral X25519 keypair in locked RAM.
    let mut keypair = KioskKeypair::generate()?;
    let _ = writeln!(
        out,
        "KEYPAIR_READY=true KEY_PINNED={}",
        keypair.key_pinned()
    );

    // 4. Connect WebSocket with ACCESS token (`?role=kiosk&token=...`).
    let mut ws = match KioskWsClient::connect(&config.ws_url, tokens.access_token.as_str()).await {
        Ok(client) => client,
        Err(err) => {
            keypair.wipe_secret();
            return Err(err.into());
        }
    };

    // 5. Pair with the release code as kiosk_id = sub.
    let paired = match ws.pair(&normalized_code, &kiosk_id).await {
        Ok(p) => p,
        Err(err) => {
            keypair.wipe_secret();
            let _ = ws.close().await;
            return Err(err.into());
        }
    };
    let _ = writeln!(out, "SESSION_PAIRED={}", paired.session_id);

    // 6. Publish pk_kiosk_b64 + printer class/name to owner.
    if let Err(err) = ws
        .send_kiosk_pubkey(&keypair.public_key_b64(), &printer)
        .await
    {
        keypair.wipe_secret();
        let _ = ws.close().await;
        return Err(err.into());
    }
    let _ = writeln!(
        out,
        "WAITING_FOR_APPROVAL timeout={}s",
        opts.approval_timeout_secs
    );
    let _ = out.flush();

    // 7. Wait for owner approval & KWRAP-v1 key.relayed (wipe keypair immediately on deny/timeout/err).
    let timeout = Duration::from_secs(opts.approval_timeout_secs);
    let relayed_key = match ws
        .wait_for_key_relay(&paired.session_id, timeout, |status| {
            let _ = writeln!(out, "WS_STATUS={status}");
            let _ = out.flush();
        })
        .await
    {
        Ok(relayed) => relayed,
        Err(err) => {
            keypair.wipe_secret();
            let _ = ws.close().await;
            return Err(err.into());
        }
    };

    // 8. HTTP pickup with Cognito ID token (`Authorization: Bearer <IdToken>`).
    let pickup_resp = match request_pickup(
        &http,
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
            return Err(err.into());
        }
    };

    if pickup_resp.session_id != paired.session_id {
        drop(relayed_key);
        keypair.wipe_secret();
        let _ = ws.close().await;
        return Err(KioskFlowError::SessionMismatch {
            expected: paired.session_id,
            actual: pickup_resp.session_id,
        });
    }

    // 9. Stream encrypted `.zt` envelope directly into RAM (zero disk writes).
    let mut ciphertext = match download_ephemeral_ciphertext(
        &http,
        &pickup_resp.ephemeral_get_url,
        config.max_document_bytes,
    )
    .await
    {
        Ok(buf) => buf,
        Err(err) => {
            drop(relayed_key);
            keypair.wipe_secret();
            let _ = ws.close().await;
            return Err(err.into());
        }
    };

    // 10. Unwrap K_doc and decrypt document into locked RAM (wipes k_doc & ciphertext immediately).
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
            return Err(err.into());
        }
    };
    drop(relayed_key);

    // 11. Render redacted pre-wipe RAM telemetry panel.
    let document_format = detect_document_format(job.plaintext().as_slice()).to_string();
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
    let _ = writeln!(out, "{pre_wipe_panel}");
    let _ = out.flush();

    // 12. Stream locked buffer over IPP port 631 (hardcoded copies=1, zero spool files).
    let print_res = print_locked_buffer(
        &http,
        &opts.printer_uri,
        job.plaintext(),
        opts.allow_local_mock_ipp,
    )
    .await;

    // 13. CRITICAL: Immediately wipe plaintext + keypair via volatile reads even if IPP failed!
    let telemetry = job.wipe_and_build_telemetry(&mut keypair, &paired.session_id, &kiosk_id);

    let print_result = match print_res {
        Ok(res) => res,
        Err(err) => {
            let panel = render_wipe_panel(&telemetry, None, opts.use_color);
            let _ = writeln!(out, "{panel}");
            let _ = out.flush();
            let _ = ws.close().await;
            return Err(err.into());
        }
    };

    // 14. Send WS wipe-attestation with honest pin telemetry & plaintext sha256_hex.
    let attestation_sent = ws.send_wipe_attestation(&telemetry).await.is_ok();
    let wipe_panel = render_wipe_panel(&telemetry, Some(attestation_sent), opts.use_color);
    let _ = writeln!(out, "{wipe_panel}");
    let _ = out.flush();
    let _ = ws.close().await;

    if !telemetry.verified_zero {
        return Err(KioskFlowError::WipeVerificationFailed {
            non_zero_remaining: telemetry.non_zero_remaining,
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
