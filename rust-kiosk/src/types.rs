//! Shared configuration, wire contracts, and telemetry types for the Shred Print (ZeroTrace) kiosk.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Shared live backend defaults (`ap-south-1`, `ShredPrintStack`).
pub const DEFAULT_REGION: &str = "ap-south-1";
pub const DEFAULT_HTTP_BASE_URL: &str = "https://qgr8maghtj.execute-api.ap-south-1.amazonaws.com";
pub const DEFAULT_WS_URL: &str = "wss://dzk34qiod2.execute-api.ap-south-1.amazonaws.com/prod";
pub const DEFAULT_COGNITO_CLIENT_ID: &str = "6n7nmdq66a8s62qfol0pmaf7q5";
pub const DEFAULT_COGNITO_ENDPOINT: &str = "https://cognito-idp.ap-south-1.amazonaws.com/";
pub const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 70;
pub const DEFAULT_MAX_DOCUMENT_BYTES: usize = 50 * 1024 * 1024;

/// Runtime configuration for the kiosk end-to-end flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KioskConfig {
    pub region: String,
    pub http_base_url: String,
    pub ws_url: String,
    pub cognito_client_id: String,
    pub cognito_endpoint: String,
    pub printer_uri: String,
    pub approval_timeout_secs: u64,
    pub allow_local_mock_ipp: bool,
    pub allow_unknown_printer: bool,
    pub max_document_bytes: usize,
    pub pinned_printer_cert_sha256: Option<String>,
}

impl Default for KioskConfig {
    fn default() -> Self {
        Self {
            region: DEFAULT_REGION.to_string(),
            http_base_url: DEFAULT_HTTP_BASE_URL.to_string(),
            ws_url: DEFAULT_WS_URL.to_string(),
            cognito_client_id: DEFAULT_COGNITO_CLIENT_ID.to_string(),
            cognito_endpoint: DEFAULT_COGNITO_ENDPOINT.to_string(),
            printer_uri: String::new(),
            approval_timeout_secs: DEFAULT_APPROVAL_TIMEOUT_SECS,
            allow_local_mock_ipp: false,
            allow_unknown_printer: false,
            max_document_bytes: DEFAULT_MAX_DOCUMENT_BYTES,
            pinned_printer_cert_sha256: None,
        }
    }
}

/// Printer security classification matching `backend/ws_router_fn/handler.py` (`PRINTER_CLASSES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrinterClass {
    #[serde(rename = "Direct RAM-Only IPP")]
    DirectRamOnlyIpp,
    #[serde(rename = "Driver-Spooler Mode")]
    DriverSpoolerMode,
    #[serde(rename = "Commercial Copier / MFP")]
    CommercialCopierMfp,
    #[serde(rename = "Unknown")]
    Unknown,
}

impl PrinterClass {
    /// Exact wire string required by the backend WebSocket `kiosk-pubkey` route.
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::DirectRamOnlyIpp => "Direct RAM-Only IPP",
            Self::DriverSpoolerMode => "Driver-Spooler Mode",
            Self::CommercialCopierMfp => "Commercial Copier / MFP",
            Self::Unknown => "Unknown",
        }
    }
}

impl fmt::Display for PrinterClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_wire_str())
    }
}

/// Discovered IPP printer attributes and security tier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrinterInfo {
    pub name: String,
    pub class: PrinterClass,
    pub uri: String,
    pub make_and_model: Option<String>,
    pub supported_formats: Vec<String>,
}

/// Redacted pre-wipe telemetry for the judge-safe RAM status panel.
///
/// SECURITY INVARIANT: Never stores plaintext document bytes or raw key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreWipeView {
    pub session_id: String,
    pub kiosk_id: String,
    pub buffer_addr_hex: String,
    pub byte_len: usize,
    pub key_pinned: bool,
    pub buffer_pinned: bool,
    pub sha256_hex: String,
    pub printer_name: String,
    pub printer_class: PrinterClass,
    pub document_format: String,
}

/// Honest post-wipe telemetry verified via `read_volatile` and sent in `wipe-attestation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipeTelemetry {
    pub session_id: String,
    pub kiosk_id: String,
    pub wiped_bytes: usize,
    pub verified_zero: bool,
    pub key_pinned: bool,
    pub buffer_pinned: bool,
    pub sha256_hex: String,
    pub buffer_addr_hex: String,
    pub non_zero_remaining: usize,
    pub post_wipe_hex_sample: Vec<u8>,
}
