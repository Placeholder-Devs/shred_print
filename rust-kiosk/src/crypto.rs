//! Binary envelope parsing and AES-256-GCM decryption directly into `mlock`'d memory.
//!
//! Envelope layout (frozen Day-1 contract):
//! `12B nonce || ciphertext (N B) || 16B GCM tag` (minimum 28 bytes, empty AAD).

use aes_gcm::{AeadInPlace, Aes256Gcm, Key, KeyInit, Nonce, Tag};
use thiserror::Error;

use crate::locked_mem::{LockedBuffer, LockedMemError};

/// AES-256 key size in bytes.
pub const AES_256_KEY_LEN: usize = 32;
/// AES-GCM 96-bit nonce size in bytes.
pub const GCM_NONCE_LEN: usize = 12;
/// AES-GCM 128-bit authentication tag size in bytes.
pub const GCM_TAG_LEN: usize = 16;
/// Minimum valid envelope size (`12B nonce + 0B ciphertext + 16B tag`).
pub const MIN_ENVELOPE_LEN: usize = GCM_NONCE_LEN + GCM_TAG_LEN;

/// Errors returned by [`decrypt_envelope`].
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error(
        "envelope length {actual} bytes is smaller than minimum {minimum} bytes \
         (12B nonce || ct || 16B tag)"
    )]
    EnvelopeTooShort { actual: usize, minimum: usize },

    #[error("AES-256-GCM authentication or decryption failed")]
    DecryptionFailed,

    #[error(transparent)]
    LockedMem(#[from] LockedMemError),
}

/// Decrypts a ZeroTrace `.zt` envelope (`12B nonce || ct || 16B tag`, empty AAD)
/// directly into an `mlock`'d [`LockedBuffer`].
///
/// Ciphertext is copied into a page-aligned buffer that the kiosk *tries* to lock
/// before decrypting in place. Whole documents can exceed OS lock quotas (the
/// delta spec pins keys and small strip buffers, not full documents), so the
/// returned buffer's [`LockedBuffer::has_os_mlock`] must be reported honestly as
/// `buffer_pinned`. If authentication fails, the buffer is zeroized on drop.
pub fn decrypt_envelope(key: &[u8; AES_256_KEY_LEN], envelope: &[u8]) -> Result<LockedBuffer, CryptoError> {
    if envelope.len() < MIN_ENVELOPE_LEN {
        return Err(CryptoError::EnvelopeTooShort {
            actual: envelope.len(),
            minimum: MIN_ENVELOPE_LEN,
        });
    }

    let (nonce_bytes, ct_and_tag) = envelope.split_at(GCM_NONCE_LEN);
    let ct_len = ct_and_tag.len() - GCM_TAG_LEN;
    let (ct_bytes, tag_bytes) = ct_and_tag.split_at(ct_len);

    // Try to lock destination pages BEFORE writing or decrypting plaintext.
    let mut output = LockedBuffer::new_zeroed_best_effort(ct_len);
    output.as_mut_slice().copy_from_slice(ct_bytes);

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(nonce_bytes);
    let tag = Tag::from_slice(tag_bytes);

    if cipher
        .decrypt_in_place_detached(nonce, b"", output.as_mut_slice(), tag)
        .is_err()
    {
        // `output` is explicitly wiped & unlocked in Drop; `cipher` implements ZeroizeOnDrop.
        return Err(CryptoError::DecryptionFailed);
    }

    Ok(output)
}
