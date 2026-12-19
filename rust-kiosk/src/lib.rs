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
//! - [`types`], [`cognito`], [`ws_client`], [`pickup`], [`ipp`], [`wipe_panel`]: Day-2 kiosk E2E modules
//! - [`raster`]: in-RAM JPEG/PNG to PWG Raster rendering (fast printing on low-cost printers)
//! - [`hardening`]: start-up process hardening (no crash dumps of document memory)

pub mod cognito;
pub mod crypto;
pub mod hardening;
pub mod ipp;
pub mod kiosk_flow;
pub mod kwrap;
pub mod locked_mem;
pub mod pdf_meta;
pub mod pickup;
pub mod printer;
pub mod raster;
pub mod types;
pub mod wipe;
pub mod wipe_panel;
pub mod ws_client;

#[cfg(feature = "gui")]
pub mod gui;

pub use crypto::{
    decrypt_envelope, CryptoError, AES_256_KEY_LEN, GCM_NONCE_LEN, GCM_TAG_LEN, MIN_ENVELOPE_LEN,
};
pub use kwrap::{
    derive_sas, wrap_k_doc, wrap_k_doc_with, KioskKeypair, KwrapError, KWRAP_BLOB_LEN, KWRAP_INFO,
    KWRAP_VERSION, K_DOC_LEN, SAS_DOMAIN, X25519_KEY_LEN,
};
pub use locked_mem::{
    check_memlock_limit, get_memlock_limit, page_size, LockedBuffer, LockedMemError,
    MemlockLimit,
};
pub use printer::{is_printer_allowed, printer_allowlist, validate_printer_target, PrinterError};
pub use types::{
    KioskConfig, PreWipeView, PrinterClass, PrinterInfo, WipeTelemetry,
    DEFAULT_APPROVAL_TIMEOUT_SECS, DEFAULT_COGNITO_CLIENT_ID, DEFAULT_COGNITO_ENDPOINT,
    DEFAULT_HTTP_BASE_URL, DEFAULT_MAX_DOCUMENT_BYTES, DEFAULT_REGION, DEFAULT_WS_URL,
};
pub use wipe::{verify_all_zero_volatile, verify_wiped};
