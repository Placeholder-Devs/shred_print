//! Printer destination allowlist enforcement.
//!
//! Blocks virtual, file-output, PDF/XPS, and loopback printer destinations
//! (case-insensitively) so decrypted documents can only be routed to physical
//! or non-loopback network printers.

use std::net::IpAddr;
use thiserror::Error;

pub(crate) const VIRTUAL_DENIED_SUBSTRINGS_CI: &[&str] = &[
    "print to pdf",
    "microsoft print to pdf",
    "microsoft xps document writer",
    "microsoft shared fax",
    "windows fax",
    "hp fax",
    "shared fax",
    "fax driver",
    "cups-pdf",
    "cups-brf",
    "snagit",
    "evernote",
    "ghostscript",
    "imagewriter",
    "portprompt",
    "print to file",
    "pdf",
    "xps",
    "onenote",
    "virtual",
    "/dev/null",
];

pub(crate) const VIRTUAL_DENIED_EXACT_NAMES_CI: &[&str] =
    &["fax", "microsoft fax", "nul", "null", "stdout", "stderr"];

const LOOPBACK_DENIED_SUBSTRINGS_CI: &[&str] = &["localhost", "127.0.0.1", "::1"];

const ALLOWED_URI_SCHEMES: &[&str] = &["ipp", "ipps", "lpd", "socket", "http", "https", "usb", "smb"];
const NETWORK_URI_SCHEMES: &[&str] = &["ipp", "ipps", "lpd", "socket", "http", "https", "smb"];

/// Errors returned when validating a printer target against [`printer_allowlist`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PrinterError {
    #[error("printer target must not be empty")]
    EmptyTarget,

    #[error("printer target contains invalid control characters")]
    InvalidCharacters,

    #[error("printer target '{target}' rejected: {reason}")]
    RejectedDestination { target: String, reason: String },
}

fn is_disallowed_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    if let IpAddr::V6(v6) = ip {
        if let Some(mapped_v4) = v6.to_ipv4_mapped() {
            return mapped_v4.is_loopback() || mapped_v4.is_unspecified();
        }
    }
    false
}

fn extract_host_from_authority(authority: &str) -> &str {
    // Strip optional userinfo (`user@host`).
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = host_port.strip_prefix('[') {
        // Bracketed IPv6 literal: `[::1]:631` -> `::1`.
        rest.split(']').next().unwrap_or(rest)
    } else if host_port.matches(':').count() == 1 {
        // `host:port` -> `host`.
        host_port.split(':').next().unwrap_or(host_port)
    } else {
        host_port
    }
}

fn is_disallowed_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "localhost.localdomain"
        || lower == "ip6-localhost"
    {
        return true;
    }

    if let Ok(ip) = lower.parse::<IpAddr>() {
        return is_disallowed_ip(ip);
    }

    false
}

/// Validates a printer destination against the ZeroTrace allowlist.
///
/// Returns `Ok(())` only for non-empty physical or non-loopback network printer targets.
pub fn printer_allowlist(target: &str) -> Result<(), PrinterError> {
    validate_printer_target(target).map(|_| ())
}

/// Validates and trims a printer destination against the ZeroTrace allowlist.
pub fn validate_printer_target(target: &str) -> Result<String, PrinterError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(PrinterError::EmptyTarget);
    }

    if trimmed.chars().any(|c| c.is_control()) {
        return Err(PrinterError::InvalidCharacters);
    }

    let lower = trimmed.to_ascii_lowercase();

    check_virtual_printer_label(trimmed, true)?;

    for denied in LOOPBACK_DENIED_SUBSTRINGS_CI {
        if lower.contains(denied) {
            return Err(PrinterError::RejectedDestination {
                target: trimmed.to_string(),
                reason: format!("destination matches forbidden pattern '{denied}'"),
            });
        }
    }

    if let Some((scheme, rest)) = lower.split_once("://") {
        if !ALLOWED_URI_SCHEMES.contains(&scheme) {
            return Err(PrinterError::RejectedDestination {
                target: trimmed.to_string(),
                reason: format!("URI scheme '{scheme}://' is not allowlisted"),
            });
        }

        if NETWORK_URI_SCHEMES.contains(&scheme) {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host = extract_host_from_authority(authority);
            if is_disallowed_host(host) {
                return Err(PrinterError::RejectedDestination {
                    target: trimmed.to_string(),
                    reason: format!("loopback or unspecified host '{host}' is forbidden"),
                });
            }
        }
    } else {
        // Non-URI target: also reject raw loopback/unspecified IP literals (e.g., `127.0.0.2`, `0.0.0.0`, `[::1]`).
        let unbracketed = trimmed.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            if is_disallowed_ip(ip) {
                return Err(PrinterError::RejectedDestination {
                    target: trimmed.to_string(),
                    reason: format!("loopback or unspecified IP '{ip}' is forbidden"),
                });
            }
        }
    }

    Ok(trimmed.to_string())
}

fn check_virtual_printer_label(trimmed: &str, reject_leading_slash: bool) -> Result<(), PrinterError> {
    let lower = trimmed.to_ascii_lowercase();
    let is_file_sink = (reject_leading_slash && lower.starts_with('/'))
        || lower.starts_with("/dev/")
        || lower.starts_with("/tmp/")
        || lower.starts_with("/var/")
        || lower.starts_with("\\\\.\\")
        || lower.starts_with("file://");
    if is_file_sink {
        return Err(PrinterError::RejectedDestination {
            target: trimmed.to_string(),
            reason: "local file or device sink is forbidden".to_string(),
        });
    }

    for exact in VIRTUAL_DENIED_EXACT_NAMES_CI {
        if lower == *exact {
            return Err(PrinterError::RejectedDestination {
                target: trimmed.to_string(),
                reason: format!("virtual/non-physical destination '{exact}' is forbidden"),
            });
        }
    }

    for denied in VIRTUAL_DENIED_SUBSTRINGS_CI {
        if lower.contains(denied) {
            return Err(PrinterError::RejectedDestination {
                target: trimmed.to_string(),
                reason: format!("destination matches forbidden pattern '{denied}'"),
            });
        }
    }

    Ok(())
}

/// Validates IPP-reported printer metadata (`printer-name`, `printer-make-and-model`,
/// `printer-info`) against the virtual-printer denylist while skipping empty values.
pub(crate) fn check_virtual_printer_metadata(value: &str) -> Result<(), PrinterError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    check_virtual_printer_label(trimmed, false)
}

/// Convenience predicate returning `true` when `target` passes [`printer_allowlist`].
pub fn is_printer_allowed(target: &str) -> bool {
    printer_allowlist(target).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_ipv4_mapped_ipv6_loopback_rejected() {
        assert!(!is_printer_allowed("ipp://[::ffff:127.0.0.1]:631/ipp/print"));
        assert!(!is_printer_allowed("ipp://user@127.0.0.1:631/ipp/print"));
        assert!(!is_printer_allowed("pipe:///tmp/print.pipe"));
        assert!(is_printer_allowed("ipp://printer.corp.local:631/ipp/print"));
    }

    #[test]
    fn unit_virtual_driver_denylist_blocks_virtual_but_allows_physical_mfp() {
        for denied in [
            "Microsoft Shared Fax Driver",
            "Windows Fax",
            "HP Fax",
            "Shared Fax",
            "Generic Fax Driver",
            "cups-brf",
            "Snagit 2024",
            "Evernote Printer",
            "Ghostscript PDF",
            "Microsoft Office Document ImageWriter",
            "PORTPROMPT:",
            "Print to File",
            "Fax",
        ] {
            assert!(
                !is_printer_allowed(denied),
                "expected virtual driver '{denied}' to be rejected"
            );
            assert!(
                check_virtual_printer_metadata(denied).is_err(),
                "expected metadata '{denied}' to be rejected"
            );
        }

        // Physical MFP descriptions must not trigger false positives on bare "fax".
        for allowed in [
            "HP LaserJet MFP M428fdw",
            "Color LaserJet Print/Copy/Scan/Fax",
            "Floor 2 Direct IPP",
        ] {
            assert!(
                check_virtual_printer_metadata(allowed).is_ok(),
                "expected physical printer metadata '{allowed}' to be allowed"
            );
        }
    }
}
