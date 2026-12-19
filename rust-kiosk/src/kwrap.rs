//! KWRAP-v1: ephemeral X25519 wrapping of the one-time document key `K_doc`.
//!
//! The kiosk generates an ephemeral X25519 keypair whose secret lives in locked
//! memory and sends `pk_kiosk` over the WebSocket. The phone wraps `K_doc` to it:
//!
//! ```text
//! shared  = X25519(sender_esk, pk_kiosk)            (all-zero output rejected)
//! salt    = sender_epk || pk_kiosk                   (64 bytes)
//! K_wrap  = HKDF-SHA256(ikm = shared, salt, info = "flashpaper/kwrap/v1", L = 32)
//! ct||tag = AES-256-GCM(K_wrap, nonce, K_doc, aad = session_id as UTF-8)
//! blob    = 0x01 || sender_epk (32) || nonce (12) || ct (32) || tag (16)   = 93 bytes
//! ```
//!
//! AWS only relays `blob`; without the kiosk's RAM-resident secret it cannot
//! recover `K_doc`. Reference vector: `docs/kwrap_test_vector.json`.

use std::fmt;

use aes_gcm::{AeadInPlace, Aes256Gcm, Key, KeyInit, Nonce, Tag};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::locked_mem::LockedBuffer;
use crate::wipe::verify_wiped;

/// Domain separator for the visual Short Authentication String (SAS).
pub const SAS_DOMAIN: &[u8] = b"shredprint/sas/v1|";
const CROCKFORD_BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Derives a deterministic 6-character visual Short Authentication String (`XXX-XXX`)
/// from `session_id` and the kiosk's 32-byte X25519 public key (`PLAN.md` §3.1).
///
/// Computes `SHA-256("shredprint/sas/v1|" || session_id || "|" || pk_kiosk)` and encodes
/// the first 30 bits (MSB-first) as 6 Crockford Base32 characters separated by `-`.
pub fn derive_sas(session_id: &str, pk_kiosk: &[u8; X25519_KEY_LEN]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SAS_DOMAIN);
    hasher.update(session_id.as_bytes());
    hasher.update(b"|");
    hasher.update(pk_kiosk);
    let digest = hasher.finalize();

    let v = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let mut out = String::with_capacity(7);
    for i in 0..6 {
        if i == 3 {
            out.push('-');
        }
        let idx = ((v >> (27 - 5 * i)) & 0x1F) as usize;
        out.push(CROCKFORD_BASE32[idx] as char);
    }
    out
}

/// Wire-format version byte for KWRAP-v1 blobs.
pub const KWRAP_VERSION: u8 = 0x01;
/// HKDF `info` label (domain separation).
pub const KWRAP_INFO: &[u8] = b"flashpaper/kwrap/v1";
/// X25519 public/secret key size in bytes.
pub const X25519_KEY_LEN: usize = 32;
/// Wrapped document-key size in bytes (AES-256 key).
pub const K_DOC_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Total KWRAP-v1 blob size: `1 + 32 + 12 + 32 + 16`.
pub const KWRAP_BLOB_LEN: usize = 1 + X25519_KEY_LEN + NONCE_LEN + K_DOC_LEN + TAG_LEN;

/// Errors returned by KWRAP-v1 operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum KwrapError {
    #[error("wrapped key blob must be {expected} bytes, got {actual}")]
    BadLength { expected: usize, actual: usize },

    #[error("unsupported wrapped key version 0x{0:02x} (expected 0x01)")]
    BadVersion(u8),

    #[error("wrapped key is not valid base64")]
    BadBase64,

    #[error("X25519 shared secret is all-zero (low-order public key rejected)")]
    LowOrderPoint,

    #[error("unwrap failed: wrong kiosk key, wrong session_id, or tampered blob")]
    UnwrapFailed,

    #[error("kiosk secret key has already been wiped")]
    KeyWiped,

    #[error("OS random number generator failed: {0}")]
    Rng(String),
}

fn derive_k_wrap(
    shared: &[u8; 32],
    sender_epk: &[u8; X25519_KEY_LEN],
    pk_kiosk: &[u8; X25519_KEY_LEN],
    out: &mut [u8],
) {
    let mut salt = [0u8; 2 * X25519_KEY_LEN];
    salt[..X25519_KEY_LEN].copy_from_slice(sender_epk);
    salt[X25519_KEY_LEN..].copy_from_slice(pk_kiosk);
    Hkdf::<Sha256>::new(Some(&salt), shared)
        .expand(KWRAP_INFO, out)
        .expect("32-byte HKDF-SHA256 output is always valid");
}

/// Ephemeral kiosk X25519 keypair whose secret is held in a locked buffer.
pub struct KioskKeypair {
    secret: LockedBuffer,
    public: [u8; X25519_KEY_LEN],
    wiped: bool,
}

impl KioskKeypair {
    /// Generates a fresh keypair, writing the OS-random secret directly into a
    /// (best-effort) locked buffer. Check [`KioskKeypair::key_pinned`].
    pub fn generate() -> Result<Self, KwrapError> {
        let mut secret = LockedBuffer::new_zeroed_best_effort(X25519_KEY_LEN);
        getrandom::getrandom(secret.as_mut_slice()).map_err(|e| KwrapError::Rng(e.to_string()))?;
        Ok(Self::from_locked_secret(secret))
    }

    /// Builds a keypair from fixed secret bytes. Intended for reference-vector tests.
    pub fn from_secret_bytes(sk: &[u8; X25519_KEY_LEN]) -> Self {
        Self::from_locked_secret(LockedBuffer::from_slice_best_effort(sk))
    }

    fn from_locked_secret(secret: LockedBuffer) -> Self {
        let mut kp = Self {
            secret,
            public: [0u8; X25519_KEY_LEN],
            wiped: false,
        };
        kp.public = PublicKey::from(&kp.static_secret()).to_bytes();
        kp
    }

    /// Short-lived `StaticSecret` copy (zeroized on drop by x25519-dalek).
    fn static_secret(&self) -> StaticSecret {
        let mut bytes = [0u8; X25519_KEY_LEN];
        bytes.copy_from_slice(self.secret.as_slice());
        let sk = StaticSecret::from(bytes);
        bytes.zeroize();
        sk
    }

    /// The public key to send as `pk_kiosk`.
    pub fn public_key(&self) -> [u8; X25519_KEY_LEN] {
        self.public
    }

    /// `pk_kiosk` encoded as standard padded base64 (`pk_kiosk_b64` on the wire).
    pub fn public_key_b64(&self) -> String {
        B64.encode(self.public)
    }

    /// Derives the visual Short Authentication String (`XXX-XXX`) for this keypair and session.
    pub fn sas(&self, session_id: &str) -> String {
        derive_sas(session_id, &self.public)
    }

    /// Honest `key_pinned` telemetry: `true` only if the secret's pages are OS-locked.
    pub fn key_pinned(&self) -> bool {
        self.secret.has_os_mlock()
    }

    /// Unwraps a base64 KWRAP-v1 blob (`wrapped_key_b64`).
    pub fn unwrap_k_doc_b64(&self, wrapped_key_b64: &str, session_id: &str) -> Result<LockedBuffer, KwrapError> {
        let blob = B64
            .decode(wrapped_key_b64.trim())
            .map_err(|_| KwrapError::BadBase64)?;
        self.unwrap_k_doc(&blob, session_id)
    }

    /// Unwraps a KWRAP-v1 blob into a (best-effort) locked 32-byte `K_doc` buffer.
    pub fn unwrap_k_doc(&self, blob: &[u8], session_id: &str) -> Result<LockedBuffer, KwrapError> {
        if self.wiped {
            return Err(KwrapError::KeyWiped);
        }
        if blob.len() != KWRAP_BLOB_LEN {
            return Err(KwrapError::BadLength {
                expected: KWRAP_BLOB_LEN,
                actual: blob.len(),
            });
        }
        if blob[0] != KWRAP_VERSION {
            return Err(KwrapError::BadVersion(blob[0]));
        }

        let mut sender_epk = [0u8; X25519_KEY_LEN];
        sender_epk.copy_from_slice(&blob[1..33]);
        let nonce = &blob[33..45];
        let ct = &blob[45..77];
        let tag = &blob[77..93];

        let shared = self.static_secret().diffie_hellman(&PublicKey::from(sender_epk));
        if !shared.was_contributory() {
            return Err(KwrapError::LowOrderPoint);
        }

        let mut k_wrap = LockedBuffer::new_zeroed_best_effort(32);
        derive_k_wrap(shared.as_bytes(), &sender_epk, &self.public, k_wrap.as_mut_slice());
        drop(shared);

        let mut k_doc = LockedBuffer::new_zeroed_best_effort(K_DOC_LEN);
        k_doc.as_mut_slice().copy_from_slice(ct);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(k_wrap.as_slice()));
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(nonce),
                session_id.as_bytes(),
                k_doc.as_mut_slice(),
                Tag::from_slice(tag),
            )
            .map_err(|_| KwrapError::UnwrapFailed)?;
        Ok(k_doc)
    }

    /// Wipes the secret key to `0x00` now and verifies it with volatile reads.
    /// After this, every unwrap fails with [`KwrapError::KeyWiped`].
    pub fn wipe_secret(&mut self) -> bool {
        self.wiped = true;
        verify_wiped(&mut self.secret)
    }
}

impl fmt::Debug for KioskKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KioskKeypair")
            .field("public", &hex::encode(self.public))
            .field("key_pinned", &self.key_pinned())
            .field("wiped", &self.wiped)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Wraps `k_doc` to `pk_kiosk` with explicit sender key and nonce (deterministic).
///
/// The kiosk never wraps in production; this exists for reference-vector tests and
/// test tooling. Real senders must use a fresh random `sender_esk` and `nonce`.
pub fn wrap_k_doc_with(
    pk_kiosk: &[u8; X25519_KEY_LEN],
    k_doc: &[u8; K_DOC_LEN],
    session_id: &str,
    sender_esk: &[u8; X25519_KEY_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; KWRAP_BLOB_LEN], KwrapError> {
    let esk = StaticSecret::from(*sender_esk);
    let sender_epk = PublicKey::from(&esk).to_bytes();
    let shared = esk.diffie_hellman(&PublicKey::from(*pk_kiosk));
    if !shared.was_contributory() {
        return Err(KwrapError::LowOrderPoint);
    }

    let mut k_wrap = [0u8; 32];
    derive_k_wrap(shared.as_bytes(), &sender_epk, pk_kiosk, &mut k_wrap);

    let mut blob = [0u8; KWRAP_BLOB_LEN];
    blob[0] = KWRAP_VERSION;
    blob[1..33].copy_from_slice(&sender_epk);
    blob[33..45].copy_from_slice(nonce);
    blob[45..77].copy_from_slice(k_doc);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&k_wrap));
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), session_id.as_bytes(), &mut blob[45..77])
        .map_err(|_| KwrapError::UnwrapFailed)?;
    blob[77..93].copy_from_slice(tag.as_slice());
    k_wrap.zeroize();
    Ok(blob)
}

/// Wraps `k_doc` to `pk_kiosk` with a fresh random sender key and nonce.
pub fn wrap_k_doc(
    pk_kiosk: &[u8; X25519_KEY_LEN],
    k_doc: &[u8; K_DOC_LEN],
    session_id: &str,
) -> Result<[u8; KWRAP_BLOB_LEN], KwrapError> {
    let mut esk = [0u8; X25519_KEY_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut esk).map_err(|e| KwrapError::Rng(e.to_string()))?;
    getrandom::getrandom(&mut nonce).map_err(|e| KwrapError::Rng(e.to_string()))?;
    let res = wrap_k_doc_with(pk_kiosk, k_doc, session_id, &esk, &nonce);
    esk.zeroize();
    res
}
