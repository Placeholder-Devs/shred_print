//! ZeroTrace core security library (`zerotrace-core`).
//!
//! Strictly decoupled from cloud/AWS SDKs. Provides:
//! - [`locked_mem::LockedBuffer`]: `libc::mlock`-pinned buffer wiped via `zeroize::Zeroize` before `munlock`
//! - [`crypto::decrypt_envelope`]: AES-256-GCM decryption for `12B nonce || ct || 16B tag`
//! - [`wipe::verify_wiped`]: volatile `0x00` memory wipe verification
//! - [`printer::printer_allowlist`]: virtual/PDF/XPS/loopback printer rejection

pub mod crypto;
pub mod locked_mem;
pub mod printer;
pub mod wipe;

pub use crypto::{
    decrypt_envelope, CryptoError, AES_256_KEY_LEN, GCM_NONCE_LEN, GCM_TAG_LEN, MIN_ENVELOPE_LEN,
};
pub use locked_mem::{
    check_memlock_limit, get_memlock_limit, LockedBuffer, LockedMemError, MemlockLimit,
};
pub use printer::{is_printer_allowed, printer_allowlist, validate_printer_target, PrinterError};
pub use wipe::{verify_all_zero_volatile, verify_wiped};
