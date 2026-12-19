//! Pure-Rust RFC 8010/8011 IPP port 631 printer probing and in-RAM `Print-Job` (`copies=1`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::locked_mem::LockedBuffer;
use crate::raster::{self, PageSize, RasterColor, RasterTarget};
use crate::printer::{
    check_virtual_printer_metadata, validate_printer_target, PrinterError,
    VIRTUAL_DENIED_EXACT_NAMES_CI, VIRTUAL_DENIED_SUBSTRINGS_CI,
};
use crate::types::{PrinterClass, PrinterInfo};

/// Hardcoded single-copy enforcement. Shred Print never permits printing >1 copy.
pub const HARDCODED_COPIES: i32 = 1;

const IPP_VERSION_MAJOR: u8 = 0x02;
const IPP_VERSION_MINOR: u8 = 0x00;

const OP_PRINT_JOB: u16 = 0x0002;
const OP_GET_PRINTER_ATTRIBUTES: u16 = 0x000B;

const TAG_OPERATION_ATTRIBUTES: u8 = 0x01;
const TAG_JOB_ATTRIBUTES: u8 = 0x02;
const TAG_END_OF_ATTRIBUTES: u8 = 0x03;

const VAL_TAG_INTEGER: u8 = 0x21;
const VAL_TAG_BOOLEAN: u8 = 0x22;
const VAL_TAG_ENUM: u8 = 0x23;
const VAL_TAG_TEXT_WITH_LANG: u8 = 0x35;
const VAL_TAG_NAME_WITH_LANG: u8 = 0x36;
const VAL_TAG_TEXT_WITHOUT_LANG: u8 = 0x41;
const VAL_TAG_NAME_WITHOUT_LANG: u8 = 0x42;
const VAL_TAG_KEYWORD: u8 = 0x44;
const VAL_TAG_URI: u8 = 0x45;
const VAL_TAG_URI_SCHEME: u8 = 0x46;
const VAL_TAG_CHARSET: u8 = 0x47;
const VAL_TAG_NATURAL_LANGUAGE: u8 = 0x48;
const VAL_TAG_MIME_MEDIA_TYPE: u8 = 0x49;

const MAX_IPP_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_IPP_HTTP_BODY_BYTES: usize = 1024 * 1024;

/// Builds a dedicated IPP HTTP client with redirects strictly disabled.
///
/// Sends Title-Case header names (`Content-Length`, not `content-length`): some printer
/// firmware (e.g. HP Ink Tank Wireless 410) ignores lowercase headers and hangs.
pub fn build_ipp_http_client() -> Result<reqwest::Client, IppError> {
    reqwest::Client::builder()
        .http1_title_case_headers()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(IppError::Http)
}

fn get_ipp_client() -> Result<&'static reqwest::Client, IppError> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client);
    }
    let built = build_ipp_http_client()?;
    Ok(CLIENT.get_or_init(|| built))
}

const MFP_KEYWORDS: &[&str] = &[
    "mfp",
    "copier",
    "workcentre",
    "imagerunner",
    "bizhub",
    "taskalfa",
    "ecosys m",
    "ricoh mp",
    "sharp mx",
    "xerox altalink",
];

const SPOOLER_KEYWORDS: &[&str] = &["cups", "spooler", "raw queue"];

const DIRECT_IPP_FORMATS: &[&str] = &[
    "application/pdf",
    "image/pwg-raster",
    "application/octet-stream",
];

/// Verified transport security mode for the kiosk-to-printer LAN link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PrinterTlsMode {
    #[serde(rename = "ipps_pinned")]
    IppsPinned,
    #[serde(rename = "ipps_unpinned")]
    IppsUnpinned,
    #[default]
    #[serde(rename = "ipp_plaintext")]
    IppPlaintext,
}

impl PrinterTlsMode {
    /// Exact wire string sent in `kiosk-pubkey.printer_tls_mode`.
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::IppsPinned => "ipps_pinned",
            Self::IppsUnpinned => "ipps_unpinned",
            Self::IppPlaintext => "ipp_plaintext",
        }
    }
}

impl std::fmt::Display for PrinterTlsMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_wire_str())
    }
}

/// Normalizes a SHA-256 hex fingerprint by stripping colons/whitespace and lowercasing.
pub fn normalize_cert_fingerprint(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Computes the lowercase hex SHA-256 fingerprint of a DER-encoded leaf certificate.
pub fn cert_sha256_hex(leaf_cert_der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(leaf_cert_der))
}

/// Verifies a DER-encoded leaf certificate against an optional pinned SHA-256 fingerprint.
///
/// - Pin present and matches: returns `(PrinterTlsMode::IppsPinned, computed_hex)`.
/// - Pin present and mismatches (or malformed): hard-fails with [`IppError::CertPinMismatch`].
/// - No pin present (`None` or blank): returns `(PrinterTlsMode::IppsUnpinned, computed_hex)`.
pub fn verify_cert_pin(
    leaf_cert_der: &[u8],
    pinned_sha256: Option<&str>,
) -> Result<(PrinterTlsMode, String), IppError> {
    let actual = cert_sha256_hex(leaf_cert_der);
    match pinned_sha256
        .map(normalize_cert_fingerprint)
        .filter(|s| !s.is_empty())
    {
        Some(expected) => {
            if actual == expected {
                Ok((PrinterTlsMode::IppsPinned, actual))
            } else {
                Err(IppError::CertPinMismatch { expected, actual })
            }
        }
        None => Ok((PrinterTlsMode::IppsUnpinned, actual)),
    }
}

/// Derives the expected [`PrinterTlsMode`] from a printer URI and optional pin before connecting.
pub fn determine_printer_tls_mode(
    printer_uri: &str,
    pinned_sha256: Option<&str>,
) -> PrinterTlsMode {
    let lower = printer_uri.trim().to_ascii_lowercase();
    if lower.starts_with("ipps://") || lower.starts_with("https://") {
        if pinned_sha256.is_some_and(|p| !normalize_cert_fingerprint(p).is_empty()) {
            PrinterTlsMode::IppsPinned
        } else {
            PrinterTlsMode::IppsUnpinned
        }
    } else {
        PrinterTlsMode::IppPlaintext
    }
}

/// Errors produced by IPP URI resolution, protocol encoding/decoding, or HTTP transport.
#[derive(Debug, Error)]
pub enum IppError {
    #[error("printer allowlist rejected target: {0}")]
    Allowlist(#[from] PrinterError),

    #[error("invalid IPP printer URI '{uri}': {reason}")]
    InvalidUri { uri: String, reason: String },

    #[error(
        "printer TLS certificate changed (pinned SHA-256 '{expected}', got '{actual}'); refusing to print or downgrade"
    )]
    CertPinMismatch { expected: String, actual: String },

    #[error("IPP HTTP transport failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("IPP protocol error: {0}")]
    Protocol(String),

    #[error(
        "IPP server returned error status 0x{status_code:04x}{}",
        message.as_deref().map(|m| format!(": {m}")).unwrap_or_default()
    )]
    ServerStatus {
        status_code: u16,
        message: Option<String>,
    },
}

/// Decoded RFC 8010 attribute value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IppValue {
    Text(String),
    Integer(i32),
    Boolean(bool),
    Uri(String),
    Keyword(String),
    Other(u8, Vec<u8>),
}

impl IppValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) | Self::Uri(s) | Self::Keyword(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Parsed RFC 8010 IPP response packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IppResponse {
    pub version_major: u8,
    pub version_minor: u8,
    pub status_code: u16,
    pub request_id: i32,
    pub attributes: BTreeMap<String, Vec<IppValue>>,
}

/// Optional print capabilities advertised by an IPP printer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrinterCapabilities {
    pub color_modes: Vec<String>,
    pub sides: Vec<String>,
}

impl PrinterCapabilities {
    /// Returns true if the printer advertises `"monochrome"` or `"auto-monochrome"`
    /// (case-insensitive).
    pub fn supports_monochrome(&self) -> bool {
        self.color_modes.iter().any(|mode| {
            mode.eq_ignore_ascii_case("monochrome") || mode.eq_ignore_ascii_case("auto-monochrome")
        })
    }

    /// Returns true if the printer advertises `"two-sided-long-edge"` or
    /// `"two-sided-short-edge"` (case-insensitive).
    pub fn supports_two_sided(&self) -> bool {
        self.sides.iter().any(|side| {
            side.eq_ignore_ascii_case("two-sided-long-edge")
                || side.eq_ignore_ascii_case("two-sided-short-edge")
        })
    }
}

/// Optional operator-selected IPP job attributes. Copies always remains `HARDCODED_COPIES` (1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrintOptions {
    pub monochrome: bool,
    pub two_sided: bool,
}

/// Result of streaming a locked plaintext buffer via IPP `Print-Job`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrintJobResult {
    pub status_code: u16,
    pub job_id: Option<i32>,
    pub document_format: String,
    pub copies: i32,
    pub bytes_sent: usize,
    /// True if the document travelled to the printer over TLS (`ipps://`).
    pub encrypted: bool,
    /// Verified transport security mode used for this job.
    pub tls_mode: PrinterTlsMode,
    /// SHA-256 (hex) of the printer's TLS certificate, when `encrypted`.
    pub printer_cert_sha256: Option<String>,
    /// True if the kiosk rendered the image to PWG Raster in RAM before sending.
    pub rendered_raster: bool,
    /// Whether the rendered raster buffer was OS page-locked (`None` if nothing was rendered).
    pub raster_pinned: Option<bool>,
    /// True if the printer answered the `Print-Job`. False: the whole document was sent but
    /// the printer never replied (some printers print and stay silent).
    pub printer_confirmed: bool,
}

/// Time allowed to connect and send one `Print-Job`. Slow inkjets read the document only as
/// fast as they print. The wait for the printer's reply comes on top (see [`PrintTimeouts`]).
pub const PRINT_JOB_TIMEOUT: Duration = Duration::from_secs(300);
/// Time allowed to open an encrypted (TLS) connection to the printer.
pub const PRINTER_TLS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Raster settings a printer advertises for `image/pwg-raster`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RasterCaps {
    pub dpi: u32,
    pub srgb_8: bool,
    pub sgray_8: bool,
    pub page: PageSize,
}

impl RasterCaps {
    /// Picks the raster colour format: grey when `monochrome` is asked for (or colour is
    /// unavailable), otherwise sRGB.
    pub fn target(&self, monochrome: bool) -> Option<RasterTarget> {
        let color = if (monochrome && self.sgray_8) || !self.srgb_8 {
            if self.sgray_8 {
                RasterColor::Sgray8
            } else {
                return None;
            }
        } else {
            RasterColor::Srgb8
        };
        Some(RasterTarget {
            dpi: self.dpi,
            color,
            page: self.page,
        })
    }
}

/// How to send a document to a probed printer: which encrypted endpoint to use and whether
/// to render images to PWG Raster first. The default plan (nothing known) sends the document
/// unchanged over the configured URI, as before.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrintPlan {
    /// Encrypted endpoint on the *same host* as the configured URI, taken from
    /// `printer-uri-supported`: `(https_url, canonical_ipps_uri)`.
    pub secure_endpoint: Option<(String, String)>,
    /// Set if the printer accepts `image/pwg-raster` at a usable resolution and colour.
    pub raster: Option<RasterCaps>,
    /// Optional TOFU-pinned leaf TLS certificate SHA-256 hex (normalized lowercase).
    pub pinned_cert_sha256: Option<String>,
    /// Leaf TLS certificate SHA-256 hex observed during probing (for TOFU setup).
    pub observed_cert_sha256: Option<String>,
    /// Verified or expected transport mode for the printer link.
    pub tls_mode: PrinterTlsMode,
}

fn is_allowed_mock_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1")
}

fn is_disallowed_non_mock_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "localhost.localdomain"
        || lower == "ip6-localhost"
    {
        return true;
    }
    let unbracketed = lower.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if ip.is_loopback() || ip.is_unspecified() {
            return true;
        }
        if let IpAddr::V6(v6) = ip {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback() || mapped.is_unspecified();
            }
        }
    }
    false
}

fn parse_explicit_port(authority: &str) -> Option<u16> {
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = host_port.strip_prefix('[') {
        let after_bracket = rest.split_once(']')?.1;
        let port_str = after_bracket.strip_prefix(':')?;
        port_str.parse::<u16>().ok()
    } else if host_port.matches(':').count() == 1 {
        let (_, port_str) = host_port.split_once(':')?;
        port_str.parse::<u16>().ok()
    } else {
        None
    }
}

fn validate_local_mock_safety(trimmed: &str) -> Result<(), IppError> {
    if trimmed.is_empty() {
        return Err(PrinterError::EmptyTarget.into());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(PrinterError::InvalidCharacters.into());
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('/') || lower.starts_with("\\\\.\\") || lower.starts_with("file://") {
        return Err(PrinterError::RejectedDestination {
            target: trimmed.to_string(),
            reason: "local file or device sink is forbidden".to_string(),
        }
        .into());
    }

    for exact in VIRTUAL_DENIED_EXACT_NAMES_CI {
        if lower == *exact {
            return Err(PrinterError::RejectedDestination {
                target: trimmed.to_string(),
                reason: format!("virtual/non-physical destination '{exact}' is forbidden"),
            }
            .into());
        }
    }

    for denied in VIRTUAL_DENIED_SUBSTRINGS_CI {
        if lower.contains(denied) {
            return Err(PrinterError::RejectedDestination {
                target: trimmed.to_string(),
                reason: format!("destination matches forbidden pattern '{denied}'"),
            }
            .into());
        }
    }

    Ok(())
}

/// Validates a printer URI and converts it into `(http_url, canonical_ipp_uri)`.
///
/// When `allow_local_mock == false`, [`validate_printer_target`] is enforced first,
/// rejecting all loopback/virtual/PDF/XPS/file targets.
/// When `allow_local_mock == true`, virtual/PDF/XPS/file sinks are still rejected, and
/// loopback is permitted only for `127.0.0.1`, `localhost`, or `[::1]` with an
/// `ipp://`, `ipps://`, `http://`, or `https://` scheme.
pub fn resolve_ipp_http_url(
    printer_uri: &str,
    allow_local_mock: bool,
) -> Result<(String, String), IppError> {
    let trimmed = printer_uri.trim();

    if !allow_local_mock {
        validate_printer_target(trimmed)?;
    } else {
        validate_local_mock_safety(trimmed)?;
    }

    let (scheme_raw, rest) = trimmed.split_once("://").ok_or_else(|| IppError::InvalidUri {
        uri: trimmed.to_string(),
        reason: "missing URI scheme (expected ipp://, ipps://, http://, or https://)".to_string(),
    })?;

    let scheme = scheme_raw.to_ascii_lowercase();
    let (http_scheme, ipp_scheme) = match scheme.as_str() {
        "ipp" | "http" => ("http", "ipp"),
        "ipps" | "https" => ("https", "ipps"),
        other => {
            return Err(IppError::InvalidUri {
                uri: trimmed.to_string(),
                reason: format!("unsupported IPP transport scheme '{other}://'"),
            });
        }
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let explicit_port = parse_explicit_port(authority);

    let parse_input = format!("{http_scheme}://{rest}");
    let parsed = Url::parse(&parse_input).map_err(|e| IppError::InvalidUri {
        uri: trimmed.to_string(),
        reason: e.to_string(),
    })?;

    let host = parsed.host_str().ok_or_else(|| IppError::InvalidUri {
        uri: trimmed.to_string(),
        reason: "missing host".to_string(),
    })?;
    if host.is_empty() {
        return Err(IppError::InvalidUri {
            uri: trimmed.to_string(),
            reason: "empty host".to_string(),
        });
    }

    if allow_local_mock {
        if !is_allowed_mock_loopback_host(host) && is_disallowed_non_mock_host(host) {
            return Err(PrinterError::RejectedDestination {
                target: trimmed.to_string(),
                reason: format!("unspecified or disallowed host '{host}' is forbidden"),
            }
            .into());
        }
    } else if is_disallowed_non_mock_host(host) {
        return Err(PrinterError::RejectedDestination {
            target: trimmed.to_string(),
            reason: format!("loopback or unspecified host '{host}' is forbidden"),
        }
        .into());
    }

    let port = match explicit_port {
        Some(p) => p,
        None => match scheme.as_str() {
            "ipp" | "ipps" => 631,
            "http" => 80,
            "https" => 443,
            _ => 631,
        },
    };

    let path = match parsed.path() {
        "" | "/" => "/ipp/print",
        p => p,
    };

    let suffix = match parsed.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    };

    let http_url = format!("{http_scheme}://{host}:{port}{suffix}");
    let canonical_ipp_uri = format!("{ipp_scheme}://{host}:{port}{suffix}");
    Ok((http_url, canonical_ipp_uri))
}

fn push_ipp_attr_bytes(buf: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    buf.push(tag);
    let name_bytes = name.as_bytes();
    buf.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(name_bytes);
    buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buf.extend_from_slice(value);
}

fn push_ipp_attr_str(buf: &mut Vec<u8>, tag: u8, name: &str, value: &str) {
    push_ipp_attr_bytes(buf, tag, name, value.as_bytes());
}

/// Encodes an RFC 8010/8011 `Get-Printer-Attributes` (0x000B) request in IPP 2.0 wire format.
pub fn encode_get_printer_attributes(ipp_uri: &str, request_id: i32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.push(IPP_VERSION_MAJOR);
    buf.push(IPP_VERSION_MINOR);
    buf.extend_from_slice(&OP_GET_PRINTER_ATTRIBUTES.to_be_bytes());
    buf.extend_from_slice(&request_id.to_be_bytes());

    buf.push(TAG_OPERATION_ATTRIBUTES);
    push_ipp_attr_str(&mut buf, VAL_TAG_CHARSET, "attributes-charset", "utf-8");
    push_ipp_attr_str(
        &mut buf,
        VAL_TAG_NATURAL_LANGUAGE,
        "attributes-natural-language",
        "en",
    );
    push_ipp_attr_str(&mut buf, VAL_TAG_URI, "printer-uri", ipp_uri);

    let requested = [
        "printer-name",
        "printer-make-and-model",
        "printer-info",
        "document-format-supported",
        "printer-state",
        "copies-supported",
        "print-color-mode-supported",
        "sides-supported",
        // Print plan: encrypted endpoint + in-RAM raster rendering (see `extract_print_plan`).
        "printer-uri-supported",
        "pwg-raster-document-resolution-supported",
        "pwg-raster-document-type-supported",
        "media-default",
    ];
    for (idx, attr) in requested.iter().enumerate() {
        let name = if idx == 0 { "requested-attributes" } else { "" };
        push_ipp_attr_str(&mut buf, VAL_TAG_KEYWORD, name, attr);
    }

    buf.push(TAG_END_OF_ATTRIBUTES);
    buf
}

/// Encodes an RFC 8010/8011 `Print-Job` (0x0002) header in IPP 2.0 wire format with `copies=1`
/// and optional `print-color-mode` / `sides` job attributes.
pub fn encode_print_job_header_with_options(
    ipp_uri: &str,
    request_id: i32,
    document_format: &str,
    options: PrintOptions,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.push(IPP_VERSION_MAJOR);
    buf.push(IPP_VERSION_MINOR);
    buf.extend_from_slice(&OP_PRINT_JOB.to_be_bytes());
    buf.extend_from_slice(&request_id.to_be_bytes());

    buf.push(TAG_OPERATION_ATTRIBUTES);
    push_ipp_attr_str(&mut buf, VAL_TAG_CHARSET, "attributes-charset", "utf-8");
    push_ipp_attr_str(
        &mut buf,
        VAL_TAG_NATURAL_LANGUAGE,
        "attributes-natural-language",
        "en",
    );
    push_ipp_attr_str(&mut buf, VAL_TAG_URI, "printer-uri", ipp_uri);
    push_ipp_attr_str(
        &mut buf,
        VAL_TAG_MIME_MEDIA_TYPE,
        "document-format",
        document_format,
    );

    buf.push(TAG_JOB_ATTRIBUTES);
    push_ipp_attr_bytes(
        &mut buf,
        VAL_TAG_INTEGER,
        "copies",
        &HARDCODED_COPIES.to_be_bytes(),
    );
    if options.monochrome {
        push_ipp_attr_str(&mut buf, VAL_TAG_KEYWORD, "print-color-mode", "monochrome");
    }
    if options.two_sided {
        push_ipp_attr_str(&mut buf, VAL_TAG_KEYWORD, "sides", "two-sided-long-edge");
    }

    buf.push(TAG_END_OF_ATTRIBUTES);
    buf
}

/// Encodes an RFC 8010/8011 `Print-Job` (0x0002) header in IPP 2.0 wire format with `copies=1`.
pub fn encode_print_job_header(ipp_uri: &str, request_id: i32, document_format: &str) -> Vec<u8> {
    encode_print_job_header_with_options(
        ipp_uri,
        request_id,
        document_format,
        PrintOptions::default(),
    )
}

fn read_u16_be(bytes: &[u8], pos: &mut usize, ctx: &str) -> Result<u16, IppError> {
    if *pos + 2 > bytes.len() {
        return Err(IppError::Protocol(format!(
            "truncated IPP response while reading {ctx}"
        )));
    }
    let val = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]);
    *pos += 2;
    Ok(val)
}

fn decode_text_with_language(val: &[u8]) -> Option<String> {
    if val.len() < 4 {
        return None;
    }
    let lang_len = u16::from_be_bytes([val[0], val[1]]) as usize;
    let text_len_offset = 2 + lang_len;
    if text_len_offset + 2 > val.len() {
        return None;
    }
    let text_len = u16::from_be_bytes([val[text_len_offset], val[text_len_offset + 1]]) as usize;
    let text_start = text_len_offset + 2;
    if text_start + text_len != val.len() {
        return None;
    }
    Some(String::from_utf8_lossy(&val[text_start..]).into_owned())
}

fn decode_ipp_value(tag: u8, val: &[u8]) -> Result<IppValue, IppError> {
    match tag {
        VAL_TAG_INTEGER | VAL_TAG_ENUM => {
            let arr: [u8; 4] = val.try_into().map_err(|_| {
                IppError::Protocol(format!(
                    "IPP integer/enum tag 0x{tag:02x} expected 4 bytes, got {}",
                    val.len()
                ))
            })?;
            Ok(IppValue::Integer(i32::from_be_bytes(arr)))
        }
        VAL_TAG_BOOLEAN => {
            if val.len() != 1 {
                return Err(IppError::Protocol(format!(
                    "IPP boolean expected 1 byte, got {}",
                    val.len()
                )));
            }
            Ok(IppValue::Boolean(val[0] != 0))
        }
        VAL_TAG_TEXT_WITHOUT_LANG | VAL_TAG_NAME_WITHOUT_LANG => {
            Ok(IppValue::Text(String::from_utf8_lossy(val).into_owned()))
        }
        VAL_TAG_TEXT_WITH_LANG | VAL_TAG_NAME_WITH_LANG => {
            if let Some(text) = decode_text_with_language(val) {
                Ok(IppValue::Text(text))
            } else {
                Ok(IppValue::Other(tag, val.to_vec()))
            }
        }
        VAL_TAG_URI => Ok(IppValue::Uri(String::from_utf8_lossy(val).into_owned())),
        VAL_TAG_KEYWORD
        | VAL_TAG_URI_SCHEME
        | VAL_TAG_CHARSET
        | VAL_TAG_NATURAL_LANGUAGE
        | VAL_TAG_MIME_MEDIA_TYPE => {
            Ok(IppValue::Keyword(String::from_utf8_lossy(val).into_owned()))
        }
        _ => Ok(IppValue::Other(tag, val.to_vec())),
    }
}

/// Parses an RFC 8010 binary IPP response packet.
pub fn parse_ipp_response(bytes: &[u8]) -> Result<IppResponse, IppError> {
    if bytes.len() < 9 {
        return Err(IppError::Protocol(format!(
            "IPP response too short: {} bytes (minimum 9)",
            bytes.len()
        )));
    }

    let version_major = bytes[0];
    let version_minor = bytes[1];
    let status_code = u16::from_be_bytes([bytes[2], bytes[3]]);
    let request_id = i32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);

    let mut attributes: BTreeMap<String, Vec<IppValue>> = BTreeMap::new();
    let mut pos = 8usize;
    let mut current_attr_name: Option<String> = None;
    let mut saw_end = false;

    while pos < bytes.len() {
        let tag = bytes[pos];
        pos += 1;

        if tag == TAG_END_OF_ATTRIBUTES {
            saw_end = true;
            break;
        }

        if tag <= 0x0F {
            // Delimiter tag begins a new attribute group.
            current_attr_name = None;
            continue;
        }

        let name_len = read_u16_be(bytes, &mut pos, "attribute name length")? as usize;
        if pos + name_len > bytes.len() {
            return Err(IppError::Protocol(
                "truncated IPP response while reading attribute name".to_string(),
            ));
        }
        let name_bytes = &bytes[pos..pos + name_len];
        pos += name_len;

        if name_len > 0 {
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            current_attr_name = Some(name);
        } else if current_attr_name.is_none() {
            return Err(IppError::Protocol(
                "IPP multi-valued continuation without preceding attribute name".to_string(),
            ));
        }

        let val_len = read_u16_be(bytes, &mut pos, "attribute value length")? as usize;
        if pos + val_len > bytes.len() {
            return Err(IppError::Protocol(
                "truncated IPP response while reading attribute value".to_string(),
            ));
        }
        let val_bytes = &bytes[pos..pos + val_len];
        pos += val_len;

        let value = decode_ipp_value(tag, val_bytes)?;
        let attr_name = current_attr_name
            .as_ref()
            .expect("checked above")
            .clone();
        attributes.entry(attr_name).or_default().push(value);
    }

    if !saw_end {
        return Err(IppError::Protocol(
            "IPP response missing end-of-attributes tag 0x03".to_string(),
        ));
    }

    Ok(IppResponse {
        version_major,
        version_minor,
        status_code,
        request_id,
        attributes,
    })
}

/// Classifies a printer based on RFC 8010/8011 attributes returned by `Get-Printer-Attributes`.
pub fn classify_printer(resp: &IppResponse) -> PrinterClass {
    let mut descriptive_fields = Vec::new();
    for key in ["printer-name", "printer-make-and-model", "printer-info"] {
        if let Some(vals) = resp.attributes.get(key) {
            for val in vals {
                if let Some(s) = val.as_str() {
                    descriptive_fields.push(s.to_ascii_lowercase());
                }
            }
        }
    }

    let combined = descriptive_fields.join(" ");
    if MFP_KEYWORDS.iter().any(|kw| combined.contains(kw)) {
        return PrinterClass::CommercialCopierMfp;
    }

    if SPOOLER_KEYWORDS.iter().any(|kw| combined.contains(kw)) {
        return PrinterClass::DriverSpoolerMode;
    }

    if let Some(formats) = resp.attributes.get("document-format-supported") {
        let supports_direct = formats.iter().any(|val| {
            val.as_str()
                .map(|s| {
                    let lower = s.to_ascii_lowercase();
                    DIRECT_IPP_FORMATS.iter().any(|f| lower == *f)
                })
                .unwrap_or(false)
        });
        if supports_direct {
            return PrinterClass::DirectRamOnlyIpp;
        }
    }

    PrinterClass::Unknown
}

/// Detects the IPP `document-format` MIME type from magic bytes in RAM.
pub fn detect_document_format(data: &[u8]) -> &'static str {
    if data.starts_with(b"%PDF-") {
        "application/pdf"
    } else if data.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        "image/png"
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "image/jpeg"
    } else {
        "application/octet-stream"
    }
}

fn first_string_attr(resp: &IppResponse, name: &str) -> Option<String> {
    resp.attributes
        .get(name)?
        .iter()
        .find_map(|v| v.as_str().map(str::to_string))
}

fn string_list_attr(resp: &IppResponse, name: &str) -> Vec<String> {
    resp.attributes
        .get(name)
        .map(|vals| {
            vals.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Extracts optional color-mode and duplex capabilities from a `Get-Printer-Attributes` response.
pub fn extract_capabilities(resp: &IppResponse) -> PrinterCapabilities {
    PrinterCapabilities {
        color_modes: string_list_attr(resp, "print-color-mode-supported"),
        sides: string_list_attr(resp, "sides-supported"),
    }
}

const VAL_TAG_RESOLUTION: u8 = 0x32;
/// Preferred raster resolution: enough for documents, small enough to render fast.
const PREFERRED_RASTER_DPI: u32 = 300;

fn host_of(http_url: &str) -> Option<String> {
    Url::parse(http_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
}

/// Picks the advertised square dpi resolution closest to 300 dpi (72..=600 only).
fn pick_raster_dpi(resp: &IppResponse) -> Option<u32> {
    let values = resp.attributes.get("pwg-raster-document-resolution-supported")?;
    values
        .iter()
        .filter_map(|v| match v {
            IppValue::Other(VAL_TAG_RESOLUTION, b) if b.len() == 9 => {
                let x = i32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                let y = i32::from_be_bytes([b[4], b[5], b[6], b[7]]);
                let units = b[8]; // 3 = dots per inch
                (units == 3 && x == y && (72..=600).contains(&x)).then_some(x as u32)
            }
            _ => None,
        })
        .min_by_key(|dpi| dpi.abs_diff(PREFERRED_RASTER_DPI))
}

/// Derives a [`PrintPlan`] from a `Get-Printer-Attributes` response for `printer_uri`.
///
/// - `secure_endpoint`: the first advertised `ipps://` URI whose host equals the configured
///   host and that passes the same allowlist rules (a printer cannot redirect us elsewhere).
/// - `raster`: set if `image/pwg-raster` is supported with a usable dpi and `srgb_8`/`sgray_8`.
pub fn extract_print_plan(resp: &IppResponse, printer_uri: &str, allow_local_mock: bool) -> PrintPlan {
    let configured_host = resolve_ipp_http_url(printer_uri, allow_local_mock)
        .ok()
        .and_then(|(http_url, _)| host_of(&http_url));

    let secure_endpoint = configured_host.and_then(|host| {
        string_list_attr(resp, "printer-uri-supported")
            .into_iter()
            .filter(|uri| uri.to_ascii_lowercase().starts_with("ipps://"))
            .find_map(|uri| {
                let (http_url, canonical) = resolve_ipp_http_url(&uri, allow_local_mock).ok()?;
                (host_of(&http_url)? == host).then_some((http_url, canonical))
            })
    });

    let supports_pwg = string_list_attr(resp, "document-format-supported")
        .iter()
        .any(|f| f.eq_ignore_ascii_case("image/pwg-raster"));
    let types = string_list_attr(resp, "pwg-raster-document-type-supported");
    let has_type = |t: &str| types.iter().any(|v| v.eq_ignore_ascii_case(t));
    let raster = if supports_pwg {
        pick_raster_dpi(resp).and_then(|dpi| {
            let (srgb_8, sgray_8) = (has_type("srgb_8"), has_type("sgray_8"));
            (srgb_8 || sgray_8).then(|| RasterCaps {
                dpi,
                srgb_8,
                sgray_8,
                page: first_string_attr(resp, "media-default")
                    .map(|m| PageSize::from_media_keyword(&m))
                    .unwrap_or(PageSize::A4),
            })
        })
    } else {
        None
    };

    PrintPlan {
        secure_endpoint,
        raster,
        pinned_cert_sha256: None,
        observed_cert_sha256: None,
        tls_mode: determine_printer_tls_mode(printer_uri, None),
    }
}

fn extract_status_message(resp: &IppResponse) -> Option<String> {
    first_string_attr(resp, "status-message")
}

fn validate_probed_printer_metadata(resp: &IppResponse) -> Result<(), IppError> {
    for key in ["printer-name", "printer-make-and-model", "printer-info"] {
        for value in string_list_attr(resp, key) {
            check_virtual_printer_metadata(&value)?;
        }
    }
    Ok(())
}

/// Probes an IPP port 631 printer via `Get-Printer-Attributes` (5-second timeout) and returns
/// both printer classification info and optional print capabilities.
///
/// The `_http` argument is kept for caller compatibility; IPP requests always use an
/// internal client with redirects disabled (`Policy::none()`) so a malicious 3xx cannot
/// bounce requests to a forbidden host or virtual sink.
pub async fn probe_printer_capabilities(
    http: &reqwest::Client,
    printer_uri: &str,
    allow_local_mock_ipp: bool,
) -> Result<(PrinterInfo, PrinterCapabilities), IppError> {
    probe_printer_full(http, printer_uri, allow_local_mock_ipp, None)
        .await
        .map(|(info, caps, _)| (info, caps))
}

/// Probes the printer like [`probe_printer`] and also returns the [`PrintPlan`]
/// (encrypted endpoint, in-RAM raster rendering) derived from the same single request.
pub async fn probe_printer_with_plan(
    http: &reqwest::Client,
    printer_uri: &str,
    allow_local_mock_ipp: bool,
) -> Result<(PrinterInfo, PrintPlan), IppError> {
    probe_printer_with_plan_pinned(http, printer_uri, allow_local_mock_ipp, None).await
}

/// Probes the printer and enforces an optional TOFU-pinned leaf TLS certificate SHA-256
/// fingerprint when connecting over `ipps://`.
pub async fn probe_printer_with_plan_pinned(
    http: &reqwest::Client,
    printer_uri: &str,
    allow_local_mock_ipp: bool,
    pinned_cert_sha256: Option<&str>,
) -> Result<(PrinterInfo, PrintPlan), IppError> {
    probe_printer_full(http, printer_uri, allow_local_mock_ipp, pinned_cert_sha256)
        .await
        .map(|(info, _, plan)| (info, plan))
}

async fn probe_printer_full(
    _http: &reqwest::Client,
    printer_uri: &str,
    allow_local_mock_ipp: bool,
    pinned_cert_sha256: Option<&str>,
) -> Result<(PrinterInfo, PrinterCapabilities, PrintPlan), IppError> {
    let (http_url, canonical_ipp_uri) = resolve_ipp_http_url(printer_uri, allow_local_mock_ipp)?;
    let request_body = encode_get_printer_attributes(&canonical_ipp_uri, 1);
    let normalized_pin = pinned_cert_sha256
        .map(normalize_cert_fingerprint)
        .filter(|s| !s.is_empty());

    let (resp_bytes, observed_tls): (Vec<u8>, Option<(PrinterTlsMode, String)>) =
        if cfg!(windows) && http_url.starts_with("https://") {
            // ipps:// probes use the same OS TLS stack as printing (printers' old TLS suites)
            // and enforce the TOFU certificate pin before parsing any printer reply.
            probe_over_tls(&http_url, &request_body, normalized_pin.as_deref()).await?
        } else {
            let ipp_http = get_ipp_client()?;
            let resp = ipp_http
                .post(&http_url)
                .header("Content-Type", "application/ipp")
                .timeout(Duration::from_secs(5))
                .body(request_body)
                .send()
                .await?;

            if !resp.status().is_success() {
                return Err(IppError::Protocol(format!(
                    "IPP Get-Printer-Attributes HTTP status {}",
                    resp.status()
                )));
            }
            (resp.bytes().await?.to_vec(), None)
        };
    let ipp_resp = parse_ipp_response(&resp_bytes)?;

    if ipp_resp.status_code > 0x00FF {
        return Err(IppError::ServerStatus {
            status_code: ipp_resp.status_code,
            message: extract_status_message(&ipp_resp),
        });
    }

    // Reject virtual/PDF/XPS/file-sink drivers even when served from an innocent URI.
    validate_probed_printer_metadata(&ipp_resp)?;

    let make_and_model = first_string_attr(&ipp_resp, "printer-make-and-model");
    let name = first_string_attr(&ipp_resp, "printer-name")
        .or_else(|| make_and_model.clone())
        .unwrap_or_else(|| canonical_ipp_uri.clone());

    let supported_formats = string_list_attr(&ipp_resp, "document-format-supported");
    let class = classify_printer(&ipp_resp);
    let capabilities = extract_capabilities(&ipp_resp);
    let mut plan = extract_print_plan(&ipp_resp, printer_uri, allow_local_mock_ipp);
    plan.pinned_cert_sha256 = normalized_pin.clone();
    if let Some((mode, fp)) = observed_tls {
        plan.tls_mode = mode;
        plan.observed_cert_sha256 = Some(fp);
    } else {
        plan.tls_mode = determine_printer_tls_mode(&canonical_ipp_uri, normalized_pin.as_deref());
    }

    let info = PrinterInfo {
        name,
        class,
        uri: canonical_ipp_uri,
        make_and_model,
        supported_formats,
    };

    Ok((info, capabilities, plan))
}

/// Probes an IPP port 631 printer via `Get-Printer-Attributes` (5-second timeout).
pub async fn probe_printer(
    http: &reqwest::Client,
    printer_uri: &str,
    allow_local_mock: bool,
) -> Result<PrinterInfo, IppError> {
    probe_printer_capabilities(http, printer_uri, allow_local_mock)
        .await
        .map(|(info, _)| info)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn parse_http_status_code(headers: &str) -> Result<u16, IppError> {
    let status_line = headers
        .lines()
        .next()
        .ok_or_else(|| IppError::Protocol("IPP HTTP response missing status line".to_string()))?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(IppError::Protocol(format!(
            "unsupported IPP HTTP version '{version}'"
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| IppError::Protocol("IPP HTTP response missing status code".to_string()))?;
    code_str
        .parse::<u16>()
        .map_err(|_| IppError::Protocol(format!("invalid IPP HTTP status code '{code_str}'")))
}

fn parse_http_header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim())
        } else {
            None
        }
    })
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, IppError> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    loop {
        let rel_end = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| IppError::Protocol("truncated chunked IPP response".to_string()))?;
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end]).map_err(|_| {
            IppError::Protocol("invalid UTF-8 in IPP chunk size line".to_string())
        })?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| IppError::Protocol(format!("invalid IPP chunk size '{size_hex}'")))?;
        pos += rel_end + 2;

        if chunk_len == 0 {
            return Ok(out);
        }

        if out.len().saturating_add(chunk_len) > MAX_IPP_HTTP_BODY_BYTES {
            return Err(IppError::Protocol(
                "IPP HTTP response body exceeds 1 MiB limit".to_string(),
            ));
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| IppError::Protocol("IPP chunk length overflow".to_string()))?;
        if raw.len() < end + 2 || &raw[end..end + 2] != b"\r\n" {
            return Err(IppError::Protocol("truncated IPP chunk payload".to_string()));
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end + 2;
    }
}

/// Parsed connection details for one IPP-over-HTTP POST.
struct IppRequestTarget {
    connect_host: String,
    port: u16,
    head: Zeroizing<String>,
}

fn build_ipp_request_target(http_url: &str, total_len: usize) -> Result<IppRequestTarget, IppError> {
    let parsed = Url::parse(http_url).map_err(|e| IppError::InvalidUri {
        uri: http_url.to_string(),
        reason: e.to_string(),
    })?;
    let host = parsed.host_str().ok_or_else(|| IppError::InvalidUri {
        uri: http_url.to_string(),
        reason: "missing host".to_string(),
    })?;
    let connect_host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = parsed.port_or_known_default().unwrap_or(631);
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let default_port = if parsed.scheme() == "https" { 443 } else { 80 };
    let host_header = if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    // Title-Case header names: some printer firmware ignores lowercase ones.
    let head = Zeroizing::new(format!(
        "POST {path_and_query} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: application/ipp\r\n\
         Content-Length: {total_len}\r\n\
         Connection: close\r\n\r\n"
    ));
    Ok(IppRequestTarget {
        connect_host,
        port,
        head,
    })
}

/// How long the kiosk waits for the printer's reply once the whole document has been sent.
///
/// Some printers (seen live on an HP Ink Tank Wireless 410) print the page but never send
/// the `Print-Job` reply, and also hold back the end of the page until the kiosk half-closes
/// (they ignore `Content-Length`), so a long `reply_wait` stalls the page mid-print.
/// After `reply_wait` the kiosk half-closes its side ("no more data"),
/// waits `reply_wait_after_close` more, and then finishes without a reply, reporting
/// `printer_confirmed = false` instead of hanging on "Printing". A printer that closes the
/// connection without a reply after receiving the whole job is treated the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrintTimeouts {
    /// Upper bound for connecting and sending the whole job. The reply waits below start
    /// once sending is done, so the longest possible job is `total + reply_wait +
    /// reply_wait_after_close`.
    pub total: Duration,
    /// Wait for a reply after the document is fully sent, before half-closing.
    pub reply_wait: Duration,
    /// Further wait for a reply after half-closing.
    pub reply_wait_after_close: Duration,
}

/// Wait for the `Print-Job` reply before half-closing (see [`PrintTimeouts`]).
pub const DEFAULT_REPLY_WAIT_BEFORE_HALF_CLOSE: Duration = Duration::from_secs(2);

impl Default for PrintTimeouts {
    fn default() -> Self {
        Self {
            total: PRINT_JOB_TIMEOUT,
            // Short: half-close soon so printers that wait for EOF finish the page. A late
            // reply is still read after the half-close (`reply_wait_after_close`).
            reply_wait: DEFAULT_REPLY_WAIT_BEFORE_HALF_CLOSE,
            reply_wait_after_close: Duration::from_secs(15),
        }
    }
}

/// Writes one IPP request (HTTP head, IPP header, document) to `stream`.
/// The document is written straight from the caller's (locked) slice.
async fn write_ipp_request<S>(
    stream: &mut S,
    req_head: &[u8],
    ipp_header: &[u8],
    doc_bytes: &[u8],
) -> Result<(), IppError>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    stream
        .write_all(req_head)
        .await
        .map_err(|e| IppError::Protocol(format!("IPP HTTP head write failed: {e}")))?;
    stream
        .write_all(ipp_header)
        .await
        .map_err(|e| IppError::Protocol(format!("IPP header write failed: {e}")))?;
    // Stream plaintext directly from the memory-locked buffer with no heap copy.
    stream
        .write_all(doc_bytes)
        .await
        .map_err(|e| IppError::Protocol(format!("IPP document write failed: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| IppError::Protocol(format!("IPP flush failed: {e}")))
}

/// A printer connection whose write side can be closed ("no more data") while the reply can
/// still be read.
trait HalfClose: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {
    async fn half_close(&mut self) -> std::io::Result<()>;
}

impl HalfClose for TcpStream {
    async fn half_close(&mut self) -> std::io::Result<()> {
        // TCP FIN on the write side only; reading stays possible.
        AsyncWriteExt::shutdown(self).await
    }
}

#[cfg(windows)]
impl HalfClose for tokio_native_tls::TlsStream<TcpStream> {
    async fn half_close(&mut self) -> std::io::Result<()> {
        // Not `AsyncWriteExt::shutdown`: that sends TLS close_notify, after which SChannel
        // reports EOF on every read, so a late reply could never be read. Close only the TCP
        // write side underneath the TLS session instead.
        let tcp: &mut TcpStream = self.get_mut().get_mut().get_mut();
        AsyncWriteExt::shutdown(tcp).await
    }
}

/// Reads one HTTP response carrying an IPP body, appending everything received to `raw`.
/// Returns `Ok(None)` if the printer closed the connection cleanly before sending any byte
/// of a reply.
///
/// All progress lives in `raw`, so this future can be cancelled by a timeout and called
/// again without losing bytes (`AsyncRead::read` is cancel-safe).
async fn read_ipp_response<S>(
    stream: &mut S,
    raw: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, IppError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut chunk = [0u8; 4096];
    let (status_code, headers, body_start) = loop {
        let header_end = loop {
            if let Some(pos) = find_header_end(raw) {
                break pos;
            }
            if raw.len() >= MAX_IPP_HTTP_HEADER_BYTES {
                return Err(IppError::Protocol(
                    "IPP HTTP response headers exceed 64 KiB limit".to_string(),
                ));
            }
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| IppError::Protocol(format!("IPP response read failed: {e}")))?;
            if n == 0 {
                if raw.is_empty() {
                    return Ok(None);
                }
                return Err(IppError::Protocol(
                    "unexpected EOF reading IPP HTTP response headers".to_string(),
                ));
            }
            raw.extend_from_slice(&chunk[..n]);
        };

        let headers_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
        let status_code = parse_http_status_code(&headers_str)?;
        if (100..200).contains(&status_code) {
            raw.drain(..header_end);
            continue;
        }
        break (status_code, headers_str, header_end);
    };

    if !(200..300).contains(&status_code) {
        return Err(IppError::Protocol(format!(
            "IPP Print-Job HTTP status {status_code}"
        )));
    }

    let is_chunked = parse_http_header_value(&headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let content_length = parse_http_header_value(&headers, "content-length")
        .map(|v| {
            v.parse::<usize>().map_err(|_| {
                IppError::Protocol(format!("invalid IPP Content-Length header '{v}'"))
            })
        })
        .transpose()?;

    if let Some(len) = content_length {
        if len > MAX_IPP_HTTP_BODY_BYTES {
            return Err(IppError::Protocol(
                "IPP HTTP response body exceeds 1 MiB limit".to_string(),
            ));
        }
        let target_len = body_start + len;
        while raw.len() < target_len {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| IppError::Protocol(format!("IPP body read failed: {e}")))?;
            if n == 0 {
                return Err(IppError::Protocol(
                    "unexpected EOF reading IPP HTTP response body".to_string(),
                ));
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        return Ok(Some(raw[body_start..target_len].to_vec()));
    }

    loop {
        let body = &raw[body_start..];
        if body.len() > MAX_IPP_HTTP_BODY_BYTES {
            return Err(IppError::Protocol(
                "IPP HTTP response body exceeds 1 MiB limit".to_string(),
            ));
        }
        // A complete chunked body ends with the zero-length chunk; stop there instead of
        // waiting for EOF (TLS peers may close without a clean shutdown).
        if is_chunked && (body.ends_with(b"\r\n0\r\n\r\n") || body == b"0\r\n\r\n") {
            break;
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| IppError::Protocol(format!("IPP body read failed: {e}")))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }

    let body_slice = &raw[body_start..];
    if is_chunked {
        decode_chunked_body(body_slice).map(Some)
    } else {
        Ok(Some(body_slice.to_vec()))
    }
}

/// Sends a request and waits for the reply. Sending must finish by `deadline`.
///
/// With `reply_waits = Some((wait, after_close))` (print jobs) a missing reply is tolerated
/// once the whole request was sent: if the printer closes without replying, or after `wait`
/// the write side is half-closed and nothing at all has arrived `after_close` later,
/// `Ok(None)` is returned (document sent, unconfirmed). These waits start when sending ends,
/// so a slow send that finishes just before `deadline` still gets them.
/// With `None` (probes), the reply is required and must arrive by `deadline`.
async fn ipp_exchange<S: HalfClose>(
    stream: &mut S,
    req_head: &[u8],
    ipp_header: &[u8],
    doc_bytes: &[u8],
    deadline: tokio::time::Instant,
    reply_waits: Option<(Duration, Duration)>,
) -> Result<Option<Vec<u8>>, IppError> {
    tokio::time::timeout_at(
        deadline,
        write_ipp_request(stream, req_head, ipp_header, doc_bytes),
    )
    .await
    .map_err(|_| IppError::Protocol("IPP request timed out while sending".to_string()))??;
    let mut raw = Vec::new();

    let Some((wait, after_close)) = reply_waits else {
        return match tokio::time::timeout_at(deadline, read_ipp_response(stream, &mut raw)).await
        {
            Ok(Ok(Some(body))) => Ok(Some(body)),
            Ok(Ok(None)) => Err(IppError::Protocol(
                "printer closed the connection without replying".to_string(),
            )),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(IppError::Protocol(
                "IPP request timed out waiting for the reply".to_string(),
            )),
        };
    };

    if let Ok(result) = tokio::time::timeout(wait, read_ipp_response(stream, &mut raw)).await {
        return result;
    }
    // No complete reply yet: tell the printer the request is over (some wait for EOF).
    let _ = stream.half_close().await;
    match tokio::time::timeout(after_close, read_ipp_response(stream, &mut raw)).await {
        Ok(Ok(reply)) => Ok(reply),
        // The printer reset or dropped the connection after we half-closed, without a byte
        // of reply: same as no reply.
        Ok(Err(_)) | Err(_) if raw.is_empty() => Ok(None),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(IppError::Protocol(
            "printer started a reply but did not finish it".to_string(),
        )),
    }
}

async fn send_ipp_print_job_http_direct(
    http_url: &str,
    ipp_header: &[u8],
    doc_bytes: &[u8],
    timeouts: PrintTimeouts,
) -> Result<Option<Vec<u8>>, IppError> {
    let target = build_ipp_request_target(http_url, ipp_header.len() + doc_bytes.len())?;
    let deadline = tokio::time::Instant::now() + timeouts.total;
    let mut stream = tokio::time::timeout_at(
        deadline,
        TcpStream::connect((target.connect_host.as_str(), target.port)),
    )
    .await
    .map_err(|_| IppError::Protocol("IPP TCP connect timed out".to_string()))?
    .map_err(|e| IppError::Protocol(format!("IPP TCP connect failed: {e}")))?;
    ipp_exchange(
        &mut stream,
        target.head.as_bytes(),
        ipp_header,
        doc_bytes,
        deadline,
        Some((timeouts.reply_wait, timeouts.reply_wait_after_close)),
    )
    .await
}

/// Opens a TLS connection to a printer using the OS TLS stack (Windows SChannel)
/// with Trust-On-First-Use (TOFU) SHA-256 leaf certificate pinning.
///
/// Printers frequently ship self-signed certificates, so CA validation is bypassed at the
/// SChannel layer only after we immediately read the leaf certificate DER and verify it via
/// [`verify_cert_pin`]:
/// - If a pin is configured and mismatches, the connection is aborted before any document
///   byte is sent (`IppError::CertPinMismatch`).
/// - If no readable leaf certificate is presented, the connection fails closed.
#[cfg(windows)]
async fn connect_printer_tls(
    connect_host: &str,
    port: u16,
    pinned_cert_sha256: Option<&str>,
) -> Result<(tokio_native_tls::TlsStream<TcpStream>, PrinterTlsMode, String), IppError> {
    let attempt = async {
        let tcp = TcpStream::connect((connect_host, port))
            .await
            .map_err(|e| IppError::Protocol(format!("IPP TLS TCP connect failed: {e}")))?;
        let connector = native_tls::TlsConnector::builder()
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
            .build()
            .map_err(|e| IppError::Protocol(format!("IPP TLS setup failed: {e}")))?;
        let tls = tokio_native_tls::TlsConnector::from(connector)
            .connect(connect_host, tcp)
            .await
            .map_err(|e| IppError::Protocol(format!("IPP TLS handshake failed: {e}")))?;
        let cert_der = tls
            .get_ref()
            .peer_certificate()
            .map_err(|e| IppError::Protocol(format!("failed to inspect printer TLS certificate: {e}")))?
            .ok_or_else(|| IppError::Protocol("printer did not present a TLS certificate".to_string()))?
            .to_der()
            .map_err(|e| IppError::Protocol(format!("failed to encode printer TLS certificate: {e}")))?;
        let (tls_mode, fingerprint) = verify_cert_pin(&cert_der, pinned_cert_sha256)?;
        Ok((tls, tls_mode, fingerprint))
    };
    tokio::time::timeout(PRINTER_TLS_CONNECT_TIMEOUT, attempt)
        .await
        .map_err(|_| IppError::Protocol("IPP TLS connect timed out".to_string()))?
}

/// Streams a memory-locked plaintext document buffer over IPP `Print-Job` with `copies=1`
/// and optional `print-color-mode` / `sides` attributes, sending the document unchanged over
/// the configured URI. See [`print_locked_buffer_with_plan`] for encryption and rendering.
pub async fn print_locked_buffer_with_options(
    http: &reqwest::Client,
    printer_uri: &str,
    buf: &LockedBuffer,
    allow_local_mock_ipp: bool,
    options: PrintOptions,
) -> Result<PrintJobResult, IppError> {
    print_locked_buffer_with_plan(
        http,
        printer_uri,
        buf,
        allow_local_mock_ipp,
        options,
        &PrintPlan::default(),
    )
    .await
}

/// Streams a memory-locked plaintext document to the printer following `plan`
/// (from [`probe_printer_with_plan`]), with default [`PrintTimeouts`].
///
/// - **Rendering:** if the document is a JPEG/PNG and the printer accepts PWG Raster, the
///   image is rendered to a ready-to-print page in locked RAM ([`crate::raster`]) and that is
///   sent instead, so the printer does not have to decode and scale it. If rendering fails,
///   the original document is sent as before.
/// - **Encryption:** an `ipps://` URI, or a plain `ipp://` URI whose printer advertises an
///   `ipps://` endpoint on the same host, is sent over TLS (Windows). If an *advertised*
///   endpoint cannot be reached, the kiosk falls back to the configured plain URI before any
///   document byte is sent, and reports `encrypted = false`. An explicitly configured
///   `ipps://` URI never falls back.
/// - **No reply:** if the printer never answers after the whole document was sent, the job
///   finishes with `printer_confirmed = false` (see [`PrintTimeouts`]).
/// - Never writes spool or temp files; every plaintext copy lives in a [`LockedBuffer`] that
///   is zeroized on drop.
pub async fn print_locked_buffer_with_plan(
    http: &reqwest::Client,
    printer_uri: &str,
    buf: &LockedBuffer,
    allow_local_mock_ipp: bool,
    options: PrintOptions,
    plan: &PrintPlan,
) -> Result<PrintJobResult, IppError> {
    print_locked_buffer_with_plan_and_timeouts(
        http,
        printer_uri,
        buf,
        allow_local_mock_ipp,
        options,
        plan,
        PrintTimeouts::default(),
    )
    .await
}

/// [`print_locked_buffer_with_plan`] with explicit [`PrintTimeouts`].
pub async fn print_locked_buffer_with_plan_and_timeouts(
    _http: &reqwest::Client,
    printer_uri: &str,
    buf: &LockedBuffer,
    allow_local_mock_ipp: bool,
    options: PrintOptions,
    plan: &PrintPlan,
    timeouts: PrintTimeouts,
) -> Result<PrintJobResult, IppError> {
    let (http_url, canonical_ipp_uri) = resolve_ipp_http_url(printer_uri, allow_local_mock_ipp)?;

    // 1. Document: render JPEG/PNG to PWG Raster in RAM when the printer supports it.
    let rendered = match plan.raster.and_then(|caps| caps.target(options.monochrome)) {
        Some(target) if raster::is_convertible_image(buf.as_slice()) => {
            raster::render_image_to_pwg(buf.as_slice(), &target).ok()
        }
        _ => None,
    };
    let (doc, document_format): (&[u8], &str) = match &rendered {
        Some(r) => (r.as_slice(), "image/pwg-raster"),
        None => (buf.as_slice(), detect_document_format(buf.as_slice())),
    };
    let rendered_raster = rendered.is_some();
    let raster_pinned = rendered.as_ref().map(raster::RenderedRaster::pinned);

    // 2. Transport: explicit ipps, else an advertised same-host ipps endpoint, else plain.
    let explicit_tls = http_url.starts_with("https://");
    let tls_endpoint: Option<(String, String)> = if explicit_tls {
        Some((http_url.clone(), canonical_ipp_uri.clone()))
    } else {
        plan.secure_endpoint.clone()
    };

    let mut encrypted = false;
    let mut tls_mode = PrinterTlsMode::IppPlaintext;
    let mut printer_cert_sha256 = None;
    // Outer Some = sent over this transport; inner Option = printer reply (None = no reply).
    let mut outcome: Option<Option<Vec<u8>>> = None;
    let mut bytes_sent = 0usize;

    if let Some((tls_url, tls_uri)) = tls_endpoint {
        let mut header = Zeroizing::new(encode_print_job_header_with_options(
            &tls_uri,
            2,
            document_format,
            options.clone(),
        ));
        let target = build_ipp_request_target(&tls_url, header.len() + doc.len())?;
        match send_over_tls(
            &target,
            &header,
            doc,
            Some(timeouts),
            plan.pinned_cert_sha256.as_deref(),
        )
        .await
        {
            Ok((reply, mode, fingerprint)) => {
                encrypted = true;
                tls_mode = mode;
                printer_cert_sha256 = fingerprint;
                bytes_sent = header.len() + doc.len();
                outcome = Some(reply);
            }
            // Never downgrade on a certificate pin mismatch, even for an advertised endpoint.
            Err(TlsSendError::NotConnected(e @ IppError::CertPinMismatch { .. })) => {
                header.zeroize();
                return Err(e);
            }
            // Fallback only for an advertised endpoint on a plain ipp:// URI, and only before
            // any document byte leaves the kiosk. Explicit ipps:// never falls back.
            Err(TlsSendError::NotConnected(_)) if !explicit_tls => {}
            Err(TlsSendError::NotConnected(e)) | Err(TlsSendError::Exchange(e)) => {
                header.zeroize();
                return Err(e);
            }
        }
        header.zeroize();
    }

    let reply = match outcome {
        Some(reply) => reply,
        None => {
            let mut header = Zeroizing::new(encode_print_job_header_with_options(
                &canonical_ipp_uri,
                2,
                document_format,
                options,
            ));
            bytes_sent = header.len() + doc.len();
            let result = send_ipp_print_job_http_direct(&http_url, &header, doc, timeouts).await;
            header.zeroize();
            result?
        }
    };
    drop(rendered); // zeroizes the rendered raster now

    let Some(resp_bytes) = reply else {
        // Whole document sent, printer never replied: honest "sent, not confirmed".
        return Ok(PrintJobResult {
            status_code: 0,
            job_id: None,
            document_format: document_format.to_string(),
            copies: HARDCODED_COPIES,
            bytes_sent,
            encrypted,
            tls_mode,
            printer_cert_sha256,
            rendered_raster,
            raster_pinned,
            printer_confirmed: false,
        });
    };

    let ipp_resp = parse_ipp_response(&resp_bytes)?;

    if ipp_resp.status_code > 0x00FF {
        return Err(IppError::ServerStatus {
            status_code: ipp_resp.status_code,
            message: extract_status_message(&ipp_resp),
        });
    }

    let job_id = ipp_resp.attributes.get("job-id").and_then(|vals| {
        vals.iter().find_map(|v| match v {
            IppValue::Integer(id) => Some(*id),
            _ => None,
        })
    });

    Ok(PrintJobResult {
        status_code: ipp_resp.status_code,
        job_id,
        document_format: document_format.to_string(),
        copies: HARDCODED_COPIES,
        bytes_sent,
        encrypted,
        tls_mode,
        printer_cert_sha256,
        rendered_raster,
        raster_pinned,
        printer_confirmed: true,
    })
}

/// Sends a `Get-Printer-Attributes` request over TLS (Windows) with a 5-second budget.
async fn probe_over_tls(
    http_url: &str,
    request_body: &[u8],
    pinned_cert_sha256: Option<&str>,
) -> Result<(Vec<u8>, Option<(PrinterTlsMode, String)>), IppError> {
    let target = build_ipp_request_target(http_url, request_body.len())?;
    let attempt = async {
        match send_over_tls(&target, request_body, &[], None, pinned_cert_sha256).await {
            Ok((Some(body), mode, fp)) => Ok((body, fp.map(|f| (mode, f)))),
            Ok((None, _, _)) => Err(IppError::Protocol("printer did not reply".to_string())),
            Err(TlsSendError::NotConnected(e)) | Err(TlsSendError::Exchange(e)) => Err(e),
        }
    };
    tokio::time::timeout(Duration::from_secs(5), attempt)
        .await
        .map_err(|_| IppError::Protocol("IPP Get-Printer-Attributes timed out".to_string()))?
}

/// Outcome of a TLS print attempt: whether it failed before or after connecting.
enum TlsSendError {
    /// No TLS connection was established; no document byte left the kiosk.
    NotConnected(IppError),
    /// Connected; the exchange failed (bytes may have been sent). Only built by the
    /// Windows TLS code.
    #[cfg_attr(not(windows), allow(dead_code))]
    Exchange(IppError),
}

/// Sends one request over TLS. `timeouts = None` requires a reply (probes).
#[cfg(windows)]
async fn send_over_tls(
    target: &IppRequestTarget,
    ipp_header: &[u8],
    doc: &[u8],
    timeouts: Option<PrintTimeouts>,
    pinned_cert_sha256: Option<&str>,
) -> Result<(Option<Vec<u8>>, PrinterTlsMode, Option<String>), TlsSendError> {
    let (mut stream, tls_mode, fingerprint) =
        connect_printer_tls(&target.connect_host, target.port, pinned_cert_sha256)
            .await
            .map_err(TlsSendError::NotConnected)?;
    let total = timeouts.map(|t| t.total).unwrap_or(PRINT_JOB_TIMEOUT);
    let reply_waits = timeouts.map(|t| (t.reply_wait, t.reply_wait_after_close));
    let reply = ipp_exchange(
        &mut stream,
        target.head.as_bytes(),
        ipp_header,
        doc,
        tokio::time::Instant::now() + total,
        reply_waits,
    )
    .await
    .map_err(TlsSendError::Exchange)?;
    Ok((reply, tls_mode, Some(fingerprint)))
}

/// The kiosk ships for Windows; other builds have no printer TLS stack (rustls refuses the
/// TLS 1.2 RSA/CBC suites most printers offer), so TLS is reported as unavailable.
#[cfg(not(windows))]
async fn send_over_tls(
    _target: &IppRequestTarget,
    _ipp_header: &[u8],
    _doc: &[u8],
    _timeouts: Option<PrintTimeouts>,
    _pinned_cert_sha256: Option<&str>,
) -> Result<(Option<Vec<u8>>, PrinterTlsMode, Option<String>), TlsSendError> {
    Err(TlsSendError::NotConnected(IppError::Protocol(
        "encrypted printer connections (ipps://) require TLS support (Windows build)".to_string(),
    )))
}

/// Streams a memory-locked plaintext document buffer over IPP `Print-Job` with `copies=1`.
///
/// Builds the IPP header + document bytes inside `Zeroizing<Vec<u8>>` in RAM (never writing
/// spool/temp files to disk) and immediately zeroizes the request buffer after `.send().await`
/// on both success and error paths.
pub async fn print_locked_buffer(
    http: &reqwest::Client,
    printer_uri: &str,
    plaintext: &LockedBuffer,
    allow_local_mock: bool,
) -> Result<PrintJobResult, IppError> {
    print_locked_buffer_with_options(
        http,
        printer_uri,
        plaintext,
        allow_local_mock,
        PrintOptions::default(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains_attr(packet: &[u8], tag: u8, name: &str, value: &[u8]) -> bool {
        let mut expected = Vec::new();
        push_ipp_attr_bytes(&mut expected, tag, name, value);
        packet.windows(expected.len()).any(|w| w == expected.as_slice())
    }

    fn make_response(attrs: BTreeMap<String, Vec<IppValue>>) -> IppResponse {
        IppResponse {
            version_major: 2,
            version_minor: 0,
            status_code: 0,
            request_id: 1,
            attributes: attrs,
        }
    }

    #[test]
    fn get_printer_attributes_requests_color_mode_and_sides() {
        let req = encode_get_printer_attributes("ipp://192.168.1.50:631/ipp/print", 7);
        assert!(req
            .windows(b"print-color-mode-supported".len())
            .any(|w| w == b"print-color-mode-supported"));
        assert!(req
            .windows(b"sides-supported".len())
            .any(|w| w == b"sides-supported"));
        assert_eq!(req.last(), Some(&TAG_END_OF_ATTRIBUTES));
    }

    #[test]
    fn extract_capabilities_reads_color_modes_and_sides() {
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "print-color-mode-supported".to_string(),
            vec![
                IppValue::Keyword("color".to_string()),
                IppValue::Keyword("monochrome".to_string()),
                IppValue::Integer(42),
            ],
        );
        attrs.insert(
            "sides-supported".to_string(),
            vec![
                IppValue::Keyword("one-sided".to_string()),
                IppValue::Keyword("two-sided-long-edge".to_string()),
            ],
        );

        let caps = extract_capabilities(&make_response(attrs));
        assert_eq!(caps.color_modes, vec!["color", "monochrome"]);
        assert_eq!(caps.sides, vec!["one-sided", "two-sided-long-edge"]);
        assert!(caps.supports_monochrome());
        assert!(caps.supports_two_sided());
    }

    #[test]
    fn extract_capabilities_defaults_to_empty_when_missing() {
        let caps = extract_capabilities(&make_response(BTreeMap::new()));
        assert!(caps.color_modes.is_empty());
        assert!(caps.sides.is_empty());
        assert!(!caps.supports_monochrome());
        assert!(!caps.supports_two_sided());
    }

    #[test]
    fn supports_monochrome_and_two_sided_are_case_insensitive() {
        let caps_auto_short = PrinterCapabilities {
            color_modes: vec!["Auto-Monochrome".to_string()],
            sides: vec!["TWO-SIDED-SHORT-EDGE".to_string()],
        };
        assert!(caps_auto_short.supports_monochrome());
        assert!(caps_auto_short.supports_two_sided());

        let caps_color_only = PrinterCapabilities {
            color_modes: vec!["color".to_string(), "auto".to_string()],
            sides: vec!["one-sided".to_string()],
        };
        assert!(!caps_color_only.supports_monochrome());
        assert!(!caps_color_only.supports_two_sided());
    }

    #[test]
    fn encode_print_job_header_includes_copies_1_and_optional_attributes() {
        let default_hdr =
            encode_print_job_header_with_options("ipp://192.168.1.50:631/ipp/print", 1, "application/pdf", PrintOptions::default());
        assert!(contains_attr(
            &default_hdr,
            VAL_TAG_INTEGER,
            "copies",
            &1i32.to_be_bytes()
        ));
        assert!(!default_hdr
            .windows(b"print-color-mode".len())
            .any(|w| w == b"print-color-mode"));
        assert!(!default_hdr
            .windows(b"sides".len())
            .any(|w| w == b"sides"));

        let mono_hdr = encode_print_job_header_with_options(
            "ipp://192.168.1.50:631/ipp/print",
            2,
            "application/pdf",
            PrintOptions {
                monochrome: true,
                two_sided: false,
            },
        );
        assert!(contains_attr(
            &mono_hdr,
            VAL_TAG_INTEGER,
            "copies",
            &1i32.to_be_bytes()
        ));
        assert!(contains_attr(
            &mono_hdr,
            VAL_TAG_KEYWORD,
            "print-color-mode",
            b"monochrome"
        ));
        assert!(!mono_hdr.windows(b"sides".len()).any(|w| w == b"sides"));

        let duplex_mono_hdr = encode_print_job_header_with_options(
            "ipp://192.168.1.50:631/ipp/print",
            3,
            "application/pdf",
            PrintOptions {
                monochrome: true,
                two_sided: true,
            },
        );
        assert!(contains_attr(
            &duplex_mono_hdr,
            VAL_TAG_INTEGER,
            "copies",
            &1i32.to_be_bytes()
        ));
        assert!(contains_attr(
            &duplex_mono_hdr,
            VAL_TAG_KEYWORD,
            "print-color-mode",
            b"monochrome"
        ));
        assert!(contains_attr(
            &duplex_mono_hdr,
            VAL_TAG_KEYWORD,
            "sides",
            b"two-sided-long-edge"
        ));

        // Verify optional job attributes appear inside the job-attributes group before end tag.
        let job_tag_pos = duplex_mono_hdr
            .iter()
            .position(|&b| b == TAG_JOB_ATTRIBUTES)
            .expect("job-attributes tag present");
        let end_tag_pos = duplex_mono_hdr
            .iter()
            .rposition(|&b| b == TAG_END_OF_ATTRIBUTES)
            .expect("end-of-attributes tag present");
        assert!(job_tag_pos < end_tag_pos);
        let job_group = &duplex_mono_hdr[job_tag_pos..end_tag_pos];
        assert!(contains_attr(
            job_group,
            VAL_TAG_INTEGER,
            "copies",
            &1i32.to_be_bytes()
        ));
        assert!(contains_attr(
            job_group,
            VAL_TAG_KEYWORD,
            "print-color-mode",
            b"monochrome"
        ));
        assert!(contains_attr(
            job_group,
            VAL_TAG_KEYWORD,
            "sides",
            b"two-sided-long-edge"
        ));
    }

    #[test]
    fn decode_chunked_body_parses_multi_chunk_and_extensions() {
        let raw = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(raw).expect("valid chunked body");
        assert_eq!(decoded, b"hello world");
    }

    #[test]
    fn decode_chunked_body_rejects_truncated_payload() {
        let raw = b"5\r\nhel";
        assert!(decode_chunked_body(raw).is_err());
    }

    #[test]
    fn validate_probed_printer_metadata_rejects_virtual_drivers() {
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "printer-make-and-model".to_string(),
            vec![IppValue::Text("Microsoft Print to PDF".to_string())],
        );
        assert!(matches!(
            validate_probed_printer_metadata(&make_response(attrs)),
            Err(IppError::Allowlist(_))
        ));

        let mut safe_attrs = BTreeMap::new();
        safe_attrs.insert(
            "printer-info".to_string(),
            vec![IppValue::Text("Color LaserJet Print/Copy/Scan/Fax".to_string())],
        );
        assert!(validate_probed_printer_metadata(&make_response(safe_attrs)).is_ok());
    }
}
