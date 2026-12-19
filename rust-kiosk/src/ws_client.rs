//! WebSocket pairing, `kiosk-pubkey`, `key.relayed`, and `wipe-attestation` client.

use std::fmt;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use url::Url;
use zeroize::Zeroizing;

use crate::ipp::PrinterTlsMode;
use crate::types::{PrinterInfo, WipeTelemetry};

const PAIR_TIMEOUT: Duration = Duration::from_secs(15);
const WIPE_ACK_CHECK_TIMEOUT: Duration = Duration::from_millis(150);
const X25519_PUBLIC_KEY_LEN: usize = 32;
const MAX_PRINTER_NAME_CHARS: usize = 128;

/// Errors returned by the kiosk WebSocket signaling client.
///
/// SECURITY INVARIANT: Error messages never contain raw access tokens, `?token=`
/// query strings, or `wrapped_key_b64` blobs.
#[derive(Debug, Error)]
pub enum WsError {
    #[error("invalid WebSocket URL: {0}")]
    InvalidUrl(String),

    #[error("access token must not be empty")]
    EmptyAccessToken,

    #[error("release code must not be empty")]
    EmptyCode,

    #[error("kiosk_id must not be empty")]
    EmptyKioskId,

    #[error("invalid kiosk public key: {0}")]
    InvalidPublicKey(String),

    #[error("WebSocket connection error: {0}")]
    Connection(String),

    #[error("WebSocket protocol error: {0}")]
    Protocol(String),

    #[error("WebSocket disconnected unexpectedly")]
    Disconnected,

    #[error("WebSocket operation timed out")]
    TimedOut,

    #[error("session is already paired to another kiosk")]
    AlreadyPaired,

    #[error("unknown release code")]
    UnknownCode,

    #[error("session is expired, denied, or already consumed")]
    SessionGone,

    #[error("kiosk identity rejected for this session")]
    WrongIdentity,

    #[error("print request was denied by owner")]
    Denied,

    #[error("received event for unexpected session '{actual}' (expected '{expected}')")]
    SessionMismatch { expected: String, actual: String },

    #[error("server returned error: {0}")]
    ServerError(String),
}

/// Session identity confirmed by `session.paired`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedSession {
    pub session_id: String,
    pub kiosk_id: String,
}

/// Wrapped `K_doc` relay payload received from `key.relayed`.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayedKey {
    pub session_id: String,
    pub wrapped_key_b64: Zeroizing<String>,
}

impl fmt::Debug for RelayedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayedKey")
            .field("session_id", &self.session_id)
            .field("wrapped_key_b64", &"[REDACTED]")
            .finish()
    }
}

/// Async WebSocket signaling client for the Shred Print kiosk flow.
pub struct KioskWsClient {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl fmt::Debug for KioskWsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KioskWsClient").finish_non_exhaustive()
    }
}

/// Builds the authenticated kiosk WebSocket URL by appending `role=kiosk` and
/// `token=<access_token>`, preserving any existing query parameters.
pub fn build_kiosk_ws_url(ws_base_url: &str, access_token: &str) -> Result<String, WsError> {
    let token = access_token.trim();
    if token.is_empty() {
        return Err(WsError::EmptyAccessToken);
    }

    let mut parsed =
        Url::parse(ws_base_url.trim()).map_err(|e| WsError::InvalidUrl(redact_sensitive(&e.to_string())))?;

    match parsed.scheme() {
        "ws" | "wss" => {}
        scheme => {
            return Err(WsError::InvalidUrl(format!(
                "unsupported scheme '{scheme}'; expected ws or wss"
            )));
        }
    }
    if !parsed.has_host() {
        return Err(WsError::InvalidUrl("missing host".to_string()));
    }

    parsed
        .query_pairs_mut()
        .append_pair("role", "kiosk")
        .append_pair("token", token);

    Ok(parsed.into())
}

impl KioskWsClient {
    /// Connects to the WebSocket signaling endpoint as a kiosk using the
    /// Cognito access token in the `?token=` query parameter.
    pub async fn connect(ws_base_url: &str, access_token: &str) -> Result<Self, WsError> {
        let ws_url = Zeroizing::new(build_kiosk_ws_url(ws_base_url, access_token)?);
        let (ws, _) = connect_async(ws_url.as_str())
            .await
            .map_err(|e| WsError::Connection(redact_sensitive(&e.to_string())))?;
        Ok(Self { ws })
    }

    /// Sends the `pair` action with an uppercase/trimmed release code and waits
    /// for `session.paired` (or a server error frame).
    pub async fn pair(&mut self, code: &str, kiosk_id: &str) -> Result<PairedSession, WsError> {
        let normalized_code = code.trim().to_ascii_uppercase();
        if normalized_code.is_empty() {
            return Err(WsError::EmptyCode);
        }

        let trimmed_kiosk_id = kiosk_id.trim();
        if trimmed_kiosk_id.is_empty() {
            return Err(WsError::EmptyKioskId);
        }

        let payload = serde_json::json!({
            "action": "pair",
            "code": normalized_code,
            "kiosk_id": trimmed_kiosk_id,
        });
        self.send_json(&payload).await?;

        let deadline = Instant::now() + PAIR_TIMEOUT;
        let txt = self.recv_text_before(deadline).await?;
        let val: Value = serde_json::from_str(&txt)
            .map_err(|_| WsError::Protocol("invalid JSON in pair response".to_string()))?;

        if let Some(err_code) = val.get("error").and_then(|v| v.as_str()) {
            return Err(map_server_error(err_code));
        }

        if val.get("event").and_then(|v| v.as_str()) == Some("session.paired") {
            let session_id = val
                .get("session_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WsError::Protocol("missing session_id in session.paired".to_string())
                })?
                .to_string();
            let resp_kiosk_id = val
                .get("kiosk_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WsError::Protocol("missing kiosk_id in session.paired".to_string())
                })?
                .to_string();
            return Ok(PairedSession {
                session_id,
                kiosk_id: resp_kiosk_id,
            });
        }

        Err(WsError::Protocol(
            "unexpected message while waiting for session.paired".to_string(),
        ))
    }

    /// Validates the 32-byte X25519 kiosk public key and sends `kiosk-pubkey`
    /// along with the printer class and sanitized printer name (`<= 128` chars).
    pub async fn send_kiosk_pubkey(
        &mut self,
        pk_kiosk_b64: &str,
        printer: &PrinterInfo,
    ) -> Result<(), WsError> {
        self.send_kiosk_pubkey_with_tls(pk_kiosk_b64, printer, None)
            .await
    }

    /// Validates the 32-byte X25519 kiosk public key and sends `kiosk-pubkey`
    /// along with the printer class, sanitized printer name (`<= 128` chars), and
    /// optional verified `printer_tls_mode` (`"ipps_pinned" | "ipps_unpinned" | "ipp_plaintext"`).
    pub async fn send_kiosk_pubkey_with_tls(
        &mut self,
        pk_kiosk_b64: &str,
        printer: &PrinterInfo,
        printer_tls_mode: Option<PrinterTlsMode>,
    ) -> Result<(), WsError> {
        let pk_trimmed = pk_kiosk_b64.trim();
        let decoded = B64_STANDARD
            .decode(pk_trimmed)
            .map_err(|_| WsError::InvalidPublicKey("must be valid standard base64".to_string()))?;
        if decoded.len() != X25519_PUBLIC_KEY_LEN {
            return Err(WsError::InvalidPublicKey(format!(
                "expected {X25519_PUBLIC_KEY_LEN} bytes, got {}",
                decoded.len()
            )));
        }

        let sanitized_name = sanitize_printer_name(&printer.name);
        let mut payload = serde_json::json!({
            "action": "kiosk-pubkey",
            "pk_kiosk_b64": pk_trimmed,
            "printer_class": printer.class.as_wire_str(),
            "printer_name": sanitized_name,
        });
        if let Some(mode) = printer_tls_mode {
            payload["printer_tls_mode"] = serde_json::Value::String(mode.as_wire_str().to_string());
        }
        self.send_json(&payload).await
    }

    /// Waits for owner approval (`session.approved`) and then `key.relayed` for
    /// `expected_session_id` within `timeout`.
    pub async fn wait_for_key_relay<F>(
        &mut self,
        expected_session_id: &str,
        timeout: Duration,
        mut on_status: F,
    ) -> Result<RelayedKey, WsError>
    where
        F: FnMut(&str),
    {
        let deadline = Instant::now() + timeout;
        loop {
            let txt = Zeroizing::new(self.recv_text_before(deadline).await?);
            let mut val: Value = serde_json::from_str(&txt)
                .map_err(|_| WsError::Protocol("invalid JSON in signaling frame".to_string()))?;

            if let Some(err_code) = val.get("error").and_then(|v| v.as_str()) {
                return Err(map_server_error(err_code));
            }

            if val.get("status").and_then(|v| v.as_str()) == Some("DENIED") {
                return Err(WsError::Denied);
            }

            match val.get("event").and_then(|v| v.as_str()) {
                Some("session.approved") => {
                    on_status("session.approved");
                }
                Some("session.denied") => {
                    return Err(WsError::Denied);
                }
                Some("key.relayed") => {
                    let actual_session_id = val
                        .get("session_id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            WsError::Protocol("missing session_id in key.relayed".to_string())
                        })?
                        .to_string();
                    if actual_session_id != expected_session_id {
                        return Err(WsError::SessionMismatch {
                            expected: expected_session_id.to_string(),
                            actual: actual_session_id,
                        });
                    }

                    let wrapped_key_b64 = match val.get_mut("wrapped_key_b64") {
                        Some(Value::String(s)) if !s.trim().is_empty() => {
                            Zeroizing::new(std::mem::take(s))
                        }
                        _ => {
                            return Err(WsError::Protocol(
                                "missing wrapped_key_b64 in key.relayed".to_string(),
                            ));
                        }
                    };

                    return Ok(RelayedKey {
                        session_id: actual_session_id,
                        wrapped_key_b64,
                    });
                }
                _ => {}
            }
        }
    }

    /// Sends `wipe-attestation` telemetry and checks briefly (`150 ms`) for an
    /// immediate server error frame without failing if no frame arrives.
    pub async fn send_wipe_attestation(&mut self, telemetry: &WipeTelemetry) -> Result<(), WsError> {
        let payload = serde_json::json!({
            "action": "wipe-attestation",
            "wiped_bytes": telemetry.wiped_bytes,
            "verified_zero": telemetry.verified_zero,
            "key_pinned": telemetry.key_pinned,
            "buffer_pinned": telemetry.buffer_pinned,
            "sha256_hex": telemetry.sha256_hex,
        });
        self.send_json(&payload).await?;

        let deadline = Instant::now() + WIPE_ACK_CHECK_TIMEOUT;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(());
            }
            match tokio::time::timeout(deadline - now, self.ws.next()).await {
                Err(_) => return Ok(()),
                Ok(None) | Ok(Some(Err(_))) => return Ok(()),
                Ok(Some(Ok(Message::Ping(p)))) => {
                    let _ = self.ws.send(Message::Pong(p)).await;
                    let _ = self.ws.flush().await;
                }
                Ok(Some(Ok(Message::Pong(_)))) | Ok(Some(Ok(Message::Frame(_)))) => continue,
                Ok(Some(Ok(Message::Close(_)))) | Ok(Some(Ok(Message::Binary(_)))) => {
                    return Ok(());
                }
                Ok(Some(Ok(Message::Text(txt)))) => {
                    if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                        if let Some(err_code) = val.get("error").and_then(|v| v.as_str()) {
                            return Err(map_server_error(err_code));
                        }
                    }
                    return Ok(());
                }
            }
        }
    }

    /// Cleanly closes the WebSocket connection.
    pub async fn close(mut self) -> Result<(), WsError> {
        match self.ws.close(None).await {
            Ok(()) => Ok(()),
            Err(tokio_tungstenite::tungstenite::Error::ConnectionClosed)
            | Err(tokio_tungstenite::tungstenite::Error::AlreadyClosed) => Ok(()),
            Err(e) => Err(WsError::Connection(redact_sensitive(&e.to_string()))),
        }
    }

    async fn send_json(&mut self, payload: &Value) -> Result<(), WsError> {
        let text = serde_json::to_string(payload)
            .map_err(|e| WsError::Protocol(format!("failed to serialize message: {e}")))?;
        self.ws
            .send(Message::Text(text))
            .await
            .map_err(|e| WsError::Connection(redact_sensitive(&e.to_string())))?;
        self.ws
            .flush()
            .await
            .map_err(|e| WsError::Connection(redact_sensitive(&e.to_string())))?;
        Ok(())
    }

    async fn recv_text_before(&mut self, deadline: Instant) -> Result<String, WsError> {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(WsError::TimedOut);
            }
            let next_msg = tokio::time::timeout(deadline - now, self.ws.next())
                .await
                .map_err(|_| WsError::TimedOut)?;

            match next_msg {
                None => return Err(WsError::Disconnected),
                Some(Err(e)) => {
                    return Err(WsError::Connection(redact_sensitive(&e.to_string())));
                }
                Some(Ok(Message::Ping(p))) => {
                    self.ws
                        .send(Message::Pong(p))
                        .await
                        .map_err(|e| WsError::Connection(redact_sensitive(&e.to_string())))?;
                    self.ws
                        .flush()
                        .await
                        .map_err(|e| WsError::Connection(redact_sensitive(&e.to_string())))?;
                }
                Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => continue,
                Some(Ok(Message::Close(_))) => return Err(WsError::Disconnected),
                Some(Ok(Message::Binary(_))) => {
                    return Err(WsError::Protocol("unexpected binary WebSocket frame".to_string()));
                }
                Some(Ok(Message::Text(txt))) => return Ok(txt),
            }
        }
    }
}

fn sanitize_printer_name(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control())
        .take(MAX_PRINTER_NAME_CHARS)
        .collect()
}

fn map_server_error(code: &str) -> WsError {
    match code {
        "already_paired" => WsError::AlreadyPaired,
        "unknown_code" => WsError::UnknownCode,
        "session_gone" => WsError::SessionGone,
        "wrong_identity" => WsError::WrongIdentity,
        "session_denied" => WsError::Denied,
        other => WsError::ServerError(redact_sensitive(other)),
    }
}

/// Redacts any `token=<secret>` query parameter or `Bearer <secret>` header substrings from error text.
pub fn redact_sensitive(input: &str) -> String {
    let mut pass1 = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find("token=") {
        pass1.push_str(&rest[..idx]);
        pass1.push_str("token=[REDACTED]");
        let after = &rest[idx + "token=".len()..];
        let end = after
            .find(|c: char| c == '&' || c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '>'))
            .unwrap_or(after.len());
        rest = &after[end..];
    }
    pass1.push_str(rest);

    let mut out = String::with_capacity(pass1.len());
    let mut rest = pass1.as_str();
    while let Some(idx) = rest.find("Bearer ") {
        out.push_str(&rest[..idx]);
        out.push_str("Bearer [REDACTED]");
        let after = &rest[idx + "Bearer ".len()..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '>' | ','))
            .unwrap_or(after.len());
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}
