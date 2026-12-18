//! HTTP pickup, in-RAM S3 presigned GET download, KWRAP-v1 unwrap, and locked decryption.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{decrypt_envelope, CryptoError, AES_256_KEY_LEN, MIN_ENVELOPE_LEN};
use crate::kwrap::{KioskKeypair, KwrapError};
use crate::locked_mem::LockedBuffer;
use crate::types::WipeTelemetry;
use crate::wipe::verify_wiped;

/// Response returned by `POST /v1/sessions/pickup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PickupResponse {
    pub session_id: String,
    pub ephemeral_key: String,
    pub ephemeral_get_url: String,
    pub expires_in: u64,
}

#[derive(Debug, Serialize)]
struct PickupRequest<'a> {
    code: String,
    kiosk_id: &'a str,
}

#[derive(Debug, Deserialize)]
struct ApiErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

/// Errors produced during session pickup, ciphertext download, key unwrap, or decryption.
#[derive(Debug, Error)]
pub enum PickupError {
    #[error("pickup unauthorized (401)")]
    Unauthorized,

    #[error("pickup forbidden ({error_code}): {message}")]
    Forbidden { error_code: String, message: String },

    #[error("unknown release code (404)")]
    UnknownCode,

    #[error("session gone ({error_code}): {message}")]
    SessionGone { error_code: String, message: String },

    #[error("pickup rate limited (429)")]
    RateLimited,

    #[error("unexpected HTTP status {0}: {1}")]
    HttpStatus(u16, String),

    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("invalid JSON response: {0}")]
    InvalidResponse(#[from] serde_json::Error),

    #[error("downloaded ciphertext ({actual_bytes} bytes) exceeds limit of {max_bytes} bytes")]
    DownloadTooLarge { max_bytes: usize, actual_bytes: usize },

    #[error(
        "downloaded ciphertext ({actual_bytes} bytes) is shorter than minimum {min_bytes} bytes"
    )]
    DownloadTooShort { min_bytes: usize, actual_bytes: usize },

    #[error("unexpected unwrapped key length {actual} bytes (expected {expected})")]
    InvalidKeyLength { expected: usize, actual: usize },

    #[error(transparent)]
    Kwrap(#[from] KwrapError),

    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

fn parse_error_body(body_text: &str, default_code: &str) -> (String, String) {
    if let Ok(parsed) = serde_json::from_str::<ApiErrorBody>(body_text) {
        let error_code = parsed
            .error
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_code.to_string());
        let message = parsed
            .message
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| body_text.to_string());
        (error_code, message)
    } else {
        (default_code.to_string(), body_text.to_string())
    }
}

/// Calls `POST <http_base_url>/v1/sessions/pickup` with the kiosk's Cognito ID token.
pub async fn request_pickup(
    http: &reqwest::Client,
    http_base_url: &str,
    id_token: &str,
    code: &str,
    kiosk_id: &str,
) -> Result<PickupResponse, PickupError> {
    let base = http_base_url.trim_end_matches('/');
    let url = format!("{base}/v1/sessions/pickup");
    let payload = PickupRequest {
        code: code.trim().to_ascii_uppercase(),
        kiosk_id,
    };

    let resp = http
        .post(&url)
        .bearer_auth(id_token)
        .json(&payload)
        .send()
        .await?;

    let status = resp.status();
    let body_text = resp.text().await?;

    if status.is_success() {
        return Ok(serde_json::from_str::<PickupResponse>(&body_text)?);
    }

    match status.as_u16() {
        401 => Err(PickupError::Unauthorized),
        403 => {
            let (error_code, message) = parse_error_body(&body_text, "forbidden");
            Err(PickupError::Forbidden {
                error_code,
                message,
            })
        }
        404 => Err(PickupError::UnknownCode),
        410 => {
            let (error_code, message) = parse_error_body(&body_text, "session_gone");
            Err(PickupError::SessionGone {
                error_code,
                message,
            })
        }
        429 => Err(PickupError::RateLimited),
        code => Err(PickupError::HttpStatus(code, body_text)),
    }
}

/// Streams an encrypted `.zt` envelope from a presigned S3 GET URL directly into
/// a zeroizing in-RAM buffer, enforcing `max_bytes` and [`MIN_ENVELOPE_LEN`].
pub async fn download_ephemeral_ciphertext(
    http: &reqwest::Client,
    presigned_get_url: &str,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, PickupError> {
    let mut resp = http.get(presigned_get_url).send().await?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(PickupError::HttpStatus(status.as_u16(), body));
    }

    if let Some(content_len) = resp.content_length() {
        if content_len > max_bytes as u64 {
            return Err(PickupError::DownloadTooLarge {
                max_bytes,
                actual_bytes: usize::try_from(content_len).unwrap_or(usize::MAX),
            });
        }
    }

    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.min(max_bytes).min(4 * 1024 * 1024))
        .unwrap_or(0);
    let mut buf = Zeroizing::new(Vec::with_capacity(initial_cap));

    while let Some(chunk) = resp.chunk().await? {
        let next_len = buf.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            buf.zeroize();
            return Err(PickupError::DownloadTooLarge {
                max_bytes,
                actual_bytes: next_len,
            });
        }
        buf.extend_from_slice(&chunk);
    }

    if buf.len() < MIN_ENVELOPE_LEN {
        let actual_bytes = buf.len();
        buf.zeroize();
        return Err(PickupError::DownloadTooShort {
            min_bytes: MIN_ENVELOPE_LEN,
            actual_bytes,
        });
    }

    Ok(buf)
}

/// Decrypted document held in locked RAM alongside redacted telemetry metadata.
pub struct DecryptedJob {
    plaintext: LockedBuffer,
    sha256_hex: String,
    buffer_addr_hex: String,
    key_pinned: bool,
    buffer_pinned: bool,
    byte_len: usize,
}

impl DecryptedJob {
    /// Returns the locked plaintext buffer.
    pub fn plaintext(&self) -> &LockedBuffer {
        &self.plaintext
    }

    /// Returns the lowercase SHA-256 hex digest of the decrypted plaintext.
    pub fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }

    /// Returns the hexadecimal virtual address of the locked plaintext buffer.
    pub fn buffer_addr_hex(&self) -> &str {
        &self.buffer_addr_hex
    }

    /// Returns whether both the kiosk X25519 secret and unwrapped `K_doc` were OS-locked.
    pub fn key_pinned(&self) -> bool {
        self.key_pinned
    }

    /// Returns whether the plaintext buffer pages are OS-locked (`mlock`/`VirtualLock`).
    pub fn buffer_pinned(&self) -> bool {
        self.buffer_pinned
    }

    /// Returns the decrypted plaintext byte length.
    pub fn byte_len(&self) -> usize {
        self.byte_len
    }

    /// Wipes the plaintext buffer and kiosk keypair secret in place, then verifies
    /// zeroization via volatile reads to construct honest [`WipeTelemetry`].
    pub fn wipe_and_build_telemetry(
        &mut self,
        keypair: &mut KioskKeypair,
        session_id: &str,
        kiosk_id: &str,
    ) -> WipeTelemetry {
        let wiped_bytes = self.plaintext.len();
        let buf_ok = verify_wiped(&mut self.plaintext);
        let kp_ok = keypair.wipe_secret();

        let sample_len = wiped_bytes.min(256);
        let mut post_wipe_hex_sample = Vec::with_capacity(sample_len);
        let mut non_zero_remaining = 0usize;
        let slice = self.plaintext.as_slice();
        let ptr = slice.as_ptr();

        for i in 0..wiped_bytes {
            // SAFETY: `i < wiped_bytes == slice.len()`, and `ptr` is valid for `wiped_bytes` bytes.
            let byte = std::hint::black_box(unsafe { core::ptr::read_volatile(ptr.add(i)) });
            if i < sample_len {
                post_wipe_hex_sample.push(byte);
            }
            if byte != 0x00 {
                non_zero_remaining += 1;
            }
        }

        let verified_zero = buf_ok && kp_ok && non_zero_remaining == 0;

        WipeTelemetry {
            session_id: session_id.to_string(),
            kiosk_id: kiosk_id.to_string(),
            wiped_bytes,
            verified_zero,
            key_pinned: self.key_pinned,
            buffer_pinned: self.buffer_pinned,
            sha256_hex: self.sha256_hex.clone(),
            buffer_addr_hex: self.buffer_addr_hex.clone(),
            non_zero_remaining,
            post_wipe_hex_sample,
        }
    }
}

impl fmt::Debug for DecryptedJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedJob")
            .field("byte_len", &self.byte_len)
            .field("sha256_hex", &self.sha256_hex)
            .field("buffer_addr_hex", &self.buffer_addr_hex)
            .field("key_pinned", &self.key_pinned)
            .field("buffer_pinned", &self.buffer_pinned)
            .field("plaintext", &"[REDACTED]")
            .finish()
    }
}

/// Unwraps `K_doc` using KWRAP-v1 and decrypts the `.zt` ciphertext envelope in locked RAM.
///
/// Guarantees that `k_doc` and `ciphertext` are wiped before returning on every path,
/// and also wipes `keypair` on any unwrap or decryption error.
pub fn unwrap_and_decrypt_in_ram(
    keypair: &mut KioskKeypair,
    wrapped_key_b64: &str,
    session_id: &str,
    ciphertext: &mut Zeroizing<Vec<u8>>,
) -> Result<DecryptedJob, PickupError> {
    let mut k_doc = match keypair.unwrap_k_doc_b64(wrapped_key_b64, session_id) {
        Ok(buf) => buf,
        Err(err) => {
            ciphertext.zeroize();
            keypair.wipe_secret();
            return Err(PickupError::Kwrap(err));
        }
    };

    let k_doc_pinned = k_doc.has_os_mlock();
    let decrypt_res = match <&[u8; AES_256_KEY_LEN]>::try_from(k_doc.as_slice()) {
        Ok(key) => decrypt_envelope(key, ciphertext.as_slice()),
        Err(_) => {
            let actual = k_doc.len();
            let _ = verify_wiped(&mut k_doc);
            ciphertext.zeroize();
            keypair.wipe_secret();
            return Err(PickupError::InvalidKeyLength {
                expected: AES_256_KEY_LEN,
                actual,
            });
        }
    };

    let _k_doc_wiped = verify_wiped(&mut k_doc);
    ciphertext.zeroize();
    drop(k_doc);

    let plaintext = match decrypt_res {
        Ok(buf) => buf,
        Err(err) => {
            keypair.wipe_secret();
            return Err(PickupError::Crypto(err));
        }
    };

    let sha256_hex = hex::encode(Sha256::digest(plaintext.as_slice()));
    let buffer_addr_hex = format!("0x{:x}", plaintext.as_slice().as_ptr() as usize);
    let key_pinned = keypair.key_pinned() && k_doc_pinned;
    let buffer_pinned = plaintext.has_os_mlock();
    let byte_len = plaintext.len();

    Ok(DecryptedJob {
        plaintext,
        sha256_hex,
        buffer_addr_hex,
        key_pinned,
        buffer_pinned,
        byte_len,
    })
}
