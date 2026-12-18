//! ZeroTrace core security library (`zerotrace-core`).
//!
//! Strictly decoupled from cloud/AWS SDKs. Provides:
//! - [`locked_mem::LockedBuffer`]: page-aligned buffer pinned with `mlock` (Unix) or
//!   `VirtualLock` (Windows), wiped via `zeroize::Zeroize` before unlock
//! - [`kwrap::KioskKeypair`]: ephemeral X25519 kiosk key in locked RAM; unwraps the
//!   KWRAP-v1 `K_doc` envelope sent by the phone
//! - [`crypto::decrypt_envelope`]: AES-256-GCM decryption for `12B nonce || ct || 16B tag`
//! - [`wipe::verify_wiped`]: volatile `0x00` memory wipe verification
//! - [`printer::printer_allowlist`]: virtual/PDF/XPS/loopback printer rejection

pub mod crypto;
pub mod kwrap;
pub mod locked_mem;
pub mod printer;
pub mod wipe;

pub use crypto::{
    decrypt_envelope, CryptoError, AES_256_KEY_LEN, GCM_NONCE_LEN, GCM_TAG_LEN, MIN_ENVELOPE_LEN,
};
pub use kwrap::{
    wrap_k_doc, wrap_k_doc_with, KioskKeypair, KwrapError, KWRAP_BLOB_LEN, KWRAP_INFO,
    KWRAP_VERSION, K_DOC_LEN, X25519_KEY_LEN,
};
pub use locked_mem::{
    check_memlock_limit, get_memlock_limit, page_size, LockedBuffer, LockedMemError,
    MemlockLimit,
};
pub use printer::{is_printer_allowed, printer_allowlist, validate_printer_target, PrinterError};
pub use wipe::{verify_all_zero_volatile, verify_wiped};
