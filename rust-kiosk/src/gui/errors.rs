//! Operator-friendly error mapping for the Shred Print kiosk GUI.
//!
//! Every [`KioskFlowError`] (and each wrapped error enum) is matched exhaustively
//! with no wildcard `_ =>` arm so new variants cannot reach the operator screen as
//! raw technical text. All `technical_detail` strings pass through
//! [`crate::ws_client::redact_sensitive`].

use crate::cognito::CognitoError;
use crate::crypto::CryptoError;
use crate::ipp::IppError;
use crate::kiosk_flow::{KioskFlowError, KioskStage};
use crate::kwrap::KwrapError;
use crate::locked_mem::LockedMemError;
use crate::pickup::PickupError;
use crate::printer::PrinterError;
use crate::ws_client::{redact_sensitive, WsError};

/// Next-step button action displayed on the error screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorAction {
    RetryCode,
    NewCode,
    NextCustomer,
    CheckPrinter,
    ChoosePrinter,
    SignInAgain,
    CloseApp,
}

/// Redacted, operator-facing error view matching §7 of the kiosk GUI spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorView {
    pub headline: String,
    pub instruction: String,
    pub technical_detail: String,
    pub next_step_label: &'static str,
    pub action: ErrorAction,
    pub print_used_up: bool,
    pub is_soft_warning: bool,
}

fn build_view(
    headline: &str,
    instruction: &str,
    technical_detail: String,
    next_step_label: &'static str,
    action: ErrorAction,
    print_used_up: bool,
    is_soft_warning: bool,
) -> ErrorView {
    ErrorView {
        headline: headline.to_string(),
        instruction: instruction.to_string(),
        technical_detail: redact_sensitive(&technical_detail),
        next_step_label,
        action,
        print_used_up,
        is_soft_warning,
    }
}

fn network_instruction(print_used_up: bool) -> &'static str {
    if print_used_up {
        "This code is now used up: ask the customer for a new pass once you're back online."
    } else {
        "Check the internet connection and try again."
    }
}

fn used_up_or_new_pass_instruction(print_used_up: bool) -> &'static str {
    if print_used_up {
        "This code is now used up: ask the customer for a new pass."
    } else {
        "Ask the customer to make a new print pass on their phone."
    }
}

fn used_up_or_retry_instruction(print_used_up: bool) -> &'static str {
    if print_used_up {
        "This code is now used up: ask the customer for a new pass."
    } else {
        "Wait a moment and try again."
    }
}

/// Maps any kiosk session failure into an operator sentence, action, and redacted technical line.
pub fn map_kiosk_error(
    stage: KioskStage,
    error: &KioskFlowError,
    print_used_up: bool,
) -> ErrorView {
    match error {
        KioskFlowError::EmptyCode => build_view(
            "Enter a 6-character pickup code.",
            "Type the 6 letters and numbers shown after ZT on the customer's phone.",
            format!("empty_code · {}", stage.as_str()),
            "Try again",
            ErrorAction::RetryCode,
            false,
            false,
        ),
        KioskFlowError::Cancelled => build_view(
            "Cancelled. Nothing was printed.",
            used_up_or_new_pass_instruction(print_used_up),
            format!("cancelled · {}", stage.as_str()),
            "Enter a new code",
            ErrorAction::NewCode,
            print_used_up,
            true,
        ),
        KioskFlowError::SessionMismatch { expected, actual } => build_view(
            "The session didn't match. Nothing was printed. Ask for a new pass.",
            used_up_or_new_pass_instruction(print_used_up),
            format!(
                "session_mismatch (expected {expected}, got {actual}) · {}",
                stage.as_str()
            ),
            "Enter a new code",
            ErrorAction::NewCode,
            print_used_up,
            false,
        ),
        KioskFlowError::WipeVerificationFailed { non_zero_remaining } => build_view(
            "Wipe check failed. Close the app and tell the team.",
            "This should never happen. Do not start another job until the team checks this kiosk.",
            format!(
                "wipe_verification_failed ({non_zero_remaining} non-zero bytes) · {}",
                stage.as_str()
            ),
            "Close app",
            ErrorAction::CloseApp,
            true,
            false,
        ),
        KioskFlowError::Cognito(err) => map_cognito_inner(stage, err, print_used_up),
        KioskFlowError::Ws(err) => map_ws_error(stage, err, print_used_up),
        KioskFlowError::Pickup(err) => map_pickup_error(stage, err, print_used_up),
        KioskFlowError::Ipp(err) => map_ipp_inner(stage, err, print_used_up),
        KioskFlowError::Kwrap(err) => map_kwrap_error(stage, err, print_used_up),
    }
}

/// Maps an IPP printer probe failure during printer setup.
pub fn map_probe_error(error: &IppError) -> ErrorView {
    map_ipp_inner(KioskStage::PrinterProbe, error, false)
}

/// Maps a Cognito sign-in failure on the sign-in screen.
pub fn map_sign_in_error(error: &CognitoError) -> ErrorView {
    map_cognito_inner(KioskStage::Auth, error, false)
}

fn map_ws_error(stage: KioskStage, error: &WsError, print_used_up: bool) -> ErrorView {
    match error {
        WsError::InvalidUrl(msg) => build_view(
            "No internet connection. The job was stopped and memory wiped.",
            "The service address isn't valid. Ask the team to check this kiosk's setup.",
            format!("invalid_ws_url: {msg} · {}", stage.as_str()),
            "Retry",
            ErrorAction::RetryCode,
            print_used_up,
            false,
        ),
        WsError::EmptyAccessToken => build_view(
            "Kiosk sign-in failed. Check the username and password.",
            "Sign in again to refresh this kiosk's access token.",
            format!("empty_access_token · {}", stage.as_str()),
            "Sign in again",
            ErrorAction::SignInAgain,
            print_used_up,
            false,
        ),
        WsError::EmptyCode => build_view(
            "Enter a 6-character pickup code.",
            "Type the 6 letters and numbers shown after ZT on the customer's phone.",
            format!("empty_code · {}", stage.as_str()),
            "Try again",
            ErrorAction::RetryCode,
            false,
            false,
        ),
        WsError::EmptyKioskId => build_view(
            "Kiosk sign-in failed. Check the username and password.",
            "Sign in again to refresh this kiosk's identity.",
            format!("empty_kiosk_id · {}", stage.as_str()),
            "Sign in again",
            ErrorAction::SignInAgain,
            print_used_up,
            false,
        ),
        WsError::InvalidPublicKey(msg) => build_view(
            "The file couldn't be opened safely. Nothing was printed. Ask for a new pass.",
            used_up_or_new_pass_instruction(print_used_up),
            format!("invalid_public_key: {msg} · {}", stage.as_str()),
            "Enter a new code",
            ErrorAction::NewCode,
            print_used_up,
            false,
        ),
        WsError::Connection(msg) => build_view(
            "No internet connection. The job was stopped and memory wiped.",
            network_instruction(print_used_up),
            format!("ws_connection_error: {msg} · {}", stage.as_str()),
            "Retry",
            ErrorAction::RetryCode,
            print_used_up,
            false,
        ),
        WsError::Protocol(msg) => build_view(
            "No internet connection. The job was stopped and memory wiped.",
            network_instruction(print_used_up),
            format!("ws_protocol_error: {msg} · {}", stage.as_str()),
            "Retry",
            ErrorAction::RetryCode,
            print_used_up,
            false,
        ),
        WsError::Disconnected => build_view(
            "No internet connection. The job was stopped and memory wiped.",
            network_instruction(print_used_up),
            format!("ws_disconnected · {}", stage.as_str()),
            "Retry",
            ErrorAction::RetryCode,
            print_used_up,
            false,
        ),
        WsError::TimedOut => build_view(
            "No approval in time. Nothing was printed. Ask the customer to try again.",
            "Each code lasts about a minute. Ask the customer to make a new print pass on their phone.",
            format!("timed_out · {}", stage.as_str()),
            "Enter a new code",
            ErrorAction::NewCode,
            print_used_up,
            true,
        ),
        WsError::AlreadyPaired => build_view(
            "Another kiosk has already opened this code.",
            "Each code can only be opened on one kiosk. Ask the customer to make a new pass if needed.",
            format!("already_paired (409) · {}", stage.as_str()),
            "Enter a new code",
            ErrorAction::NewCode,
            print_used_up,
            false,
        ),
        WsError::UnknownCode => build_view(
            "Code not found. Check the letters with the customer.",
            "Look at 'Show code to the shop' on their phone and re-enter the 6 characters after ZT.",
            format!("unknown_code (404) · {}", stage.as_str()),
            "Try again",
            ErrorAction::RetryCode,
            false,
            false,
        ),
        WsError::SessionGone => build_view(
            "This code was already used or has expired. Ask for a new print pass.",
            "Each code prints once and lasts about a minute. Ask the customer to make a new print pass on their phone.",
            format!("session_gone (410) · {}", stage.as_str()),
            "Enter a new code",
            ErrorAction::NewCode,
            true,
            false,
        ),
        WsError::WrongIdentity => build_view(
            "This kiosk isn't allowed to print this pass.",
            "Ask the customer to make a new print pass for this kiosk.",
            format!("wrong_identity (403) · {}", stage.as_str()),
            "Enter a new code",
            ErrorAction::NewCode,
            print_used_up,
            false,
        ),
        WsError::Denied => build_view(
            "The customer cancelled on their phone. Nothing was printed.",
            "No document was downloaded. You're ready for the next customer.",
            format!("session_denied · {}", stage.as_str()),
            "Next customer",
            ErrorAction::NextCustomer,
            false,
            true,
        ),
        WsError::SessionMismatch { expected, actual } => build_view(
            "The session didn't match. Nothing was printed. Ask for a new pass.",
            used_up_or_new_pass_instruction(print_used_up),
            format!(
                "ws_session_mismatch (expected {expected}, got {actual}) · {}",
                stage.as_str()
            ),
            "Enter a new code",
            ErrorAction::NewCode,
            print_used_up,
            false,
        ),
        WsError::ServerError(msg) => build_view(
            "The approval service returned an error. The job was stopped and memory wiped.",
            used_up_or_retry_instruction(print_used_up),
            format!("ws_server_error: {msg} · {}", stage.as_str()),
            "Retry",
            ErrorAction::RetryCode,
            print_used_up,
            false,
        ),
    }
}

fn map_pickup_error(stage: KioskStage, error: &PickupError, print_used_up: bool) -> ErrorView {
    match error {
        PickupError::Unauthorized => build_view(
            "Kiosk sign-in failed. Check the username and password.",
            "This kiosk's sign-in expired or was rejected. Sign in again to continue.",
            format!("pickup_unauthorized (401) · {}", stage.as_str()),
            "Sign in again",
            ErrorAction::SignInAgain,
            print_used_up,
            false,
        ),
        PickupError::Forbidden {
            error_code,
            message,
        } => match error_code.as_str() {
            "wrong_identity" => build_view(
                "This kiosk isn't allowed to print this pass.",
                "Ask the customer to make a new print pass for this kiosk.",
                format!("wrong_identity (403): {message} · {}", stage.as_str()),
                "Enter a new code",
                ErrorAction::NewCode,
                print_used_up,
                false,
            ),
            "policy_unavailable" => build_view(
                "The approval service didn't answer. Try the same code again in a few seconds.",
                "Nothing was printed and this code is still usable. Wait a moment, then retry.",
                format!("policy_unavailable (403): {message} · {}", stage.as_str()),
                "Try again",
                ErrorAction::RetryCode,
                print_used_up,
                true,
            ),
            "policy_deny" | "not_approved" | "attempt_lockout" => build_view(
                "Release blocked by the security policy. Ask the customer to make a new pass.",
                "Nothing was printed. Ask the customer to create a fresh print pass and approve it on their phone.",
                format!("{error_code} (403): {message} · {}", stage.as_str()),
                "Enter a new code",
                ErrorAction::NewCode,
                print_used_up,
                false,
            ),
            _ => build_view(
                "Release blocked by the security policy. Ask the customer to make a new pass.",
                "Nothing was printed. Ask the customer to create a fresh print pass.",
                format!("{error_code} (403): {message} · {}", stage.as_str()),
                "Enter a new code",
                ErrorAction::NewCode,
                print_used_up,
                false,
            ),
        },
        PickupError::UnknownCode => build_view(
            "Code not found. Check the letters with the customer.",
            "Look at 'Show code to the shop' on their phone and re-enter the 6 characters after ZT.",
            format!("unknown_code (404) · {}", stage.as_str()),
            "Try again",
            ErrorAction::RetryCode,
            print_used_up,
            false,
        ),
        PickupError::SessionGone {
            error_code,
            message,
        } => build_view(
            "This code was already used or has expired. Ask for a new print pass.",
            "Each code prints once and lasts about a minute. Ask the customer to make a new print pass on their phone.",
            format!("{error_code} (410): {message} · {}", stage.as_str()),
            "Enter a new code",
            ErrorAction::NewCode,
            true,
            false,
        ),
        PickupError::RateLimited => build_view(
            "Too many attempts right now. Wait a few seconds and try again.",
            used_up_or_retry_instruction(print_used_up),
            format!("rate_limited (429) · {}", stage.as_str()),
            "Try again",
            ErrorAction::RetryCode,
            print_used_up,
            false,
        ),
        PickupError::HttpStatus(status, body) => {
            if matches!(stage, KioskStage::Download) {
                build_view(
                    "The file couldn't be opened safely. Nothing was printed. Ask for a new pass.",
                    used_up_or_new_pass_instruction(print_used_up),
                    format!("download_http_{status}: {body} · {}", stage.as_str()),
                    "Enter a new code",
                    ErrorAction::NewCode,
                    print_used_up,
                    false,
                )
            } else {
                build_view(
                    "The approval service returned an error. The job was stopped and memory wiped.",
                    used_up_or_retry_instruction(print_used_up),
                    format!("pickup_http_{status}: {body} · {}", stage.as_str()),
                    "Retry",
                    ErrorAction::RetryCode,
                    print_used_up,
                    false,
                )
            }
        }
        PickupError::Http(err) => build_view(
            "No internet connection. The job was stopped and memory wiped.",
            network_instruction(print_used_up),
            format!("http_error: {err} · {}", stage.as_str()),
            "Retry",
            ErrorAction::RetryCode,
            print_used_up,
            false,
        ),
        PickupError::InvalidResponse(err) => build_view(
            "The file couldn't be opened safely. Nothing was printed. Ask for a new pass.",
            used_up_or_new_pass_instruction(print_used_up),
            format!("invalid_response: {err} · {}", stage.as_str()),
            "Enter a new code",
            ErrorAction::NewCode,
            print_used_up,
            false,
        ),
        PickupError::DownloadTooLarge {
            max_bytes,
            actual_bytes,
        } => build_view(
            "The file couldn't be opened safely. Nothing was printed. Ask for a new pass.",
            used_up_or_new_pass_instruction(print_used_up),
            format!(
                "download_too_large ({actual_bytes} > {max_bytes} bytes) · {}",
                stage.as_str()
            ),
            "Enter a new code",
            ErrorAction::NewCode,
            print_used_up,
            false,
        ),
        PickupError::DownloadTooShort {
            min_bytes,
            actual_bytes,
        } => build_view(
            "The file couldn't be opened safely. Nothing was printed. Ask for a new pass.",
            used_up_or_new_pass_instruction(print_used_up),
            format!(
                "download_too_short ({actual_bytes} < {min_bytes} bytes) · {}",
                stage.as_str()
            ),
            "Enter a new code",
            ErrorAction::NewCode,
            print_used_up,
            false,
        ),
        PickupError::InvalidKeyLength { expected, actual } => build_view(
            "The file couldn't be opened safely. Nothing was printed. Ask for a new pass.",
            used_up_or_new_pass_instruction(print_used_up),
            format!(
                "invalid_key_length ({actual} != {expected}) · {}",
                stage.as_str()
            ),
            "Enter a new code",
            ErrorAction::NewCode,
            print_used_up,
            false,
        ),
        PickupError::Kwrap(err) => map_kwrap_error(stage, err, print_used_up),
        PickupError::Crypto(err) => map_crypto_error(stage, err, print_used_up),
    }
}

fn map_kwrap_error(stage: KioskStage, error: &KwrapError, print_used_up: bool) -> ErrorView {
    let detail = match error {
        KwrapError::BadLength { expected, actual } => {
            format!("kwrap_bad_length ({actual} != {expected}) · {}", stage.as_str())
        }
        KwrapError::BadVersion(version) => {
            format!("kwrap_bad_version (0x{version:02x}) · {}", stage.as_str())
        }
        KwrapError::BadBase64 => format!("kwrap_bad_base64 · {}", stage.as_str()),
        KwrapError::LowOrderPoint => format!("kwrap_low_order_point · {}", stage.as_str()),
        KwrapError::UnwrapFailed => format!("kwrap_unwrap_failed · {}", stage.as_str()),
        KwrapError::KeyWiped => format!("kwrap_key_wiped · {}", stage.as_str()),
        KwrapError::Rng(msg) => format!("kwrap_rng_failed: {msg} · {}", stage.as_str()),
    };
    build_view(
        "The file couldn't be opened safely. Nothing was printed. Ask for a new pass.",
        used_up_or_new_pass_instruction(print_used_up),
        detail,
        "Enter a new code",
        ErrorAction::NewCode,
        print_used_up,
        false,
    )
}

fn map_crypto_error(stage: KioskStage, error: &CryptoError, print_used_up: bool) -> ErrorView {
    let detail = match error {
        CryptoError::EnvelopeTooShort { actual, minimum } => {
            format!(
                "crypto_envelope_too_short ({actual} < {minimum}) · {}",
                stage.as_str()
            )
        }
        CryptoError::DecryptionFailed => format!("crypto_decryption_failed · {}", stage.as_str()),
        CryptoError::LockedMem(locked_err) => match locked_err {
            LockedMemError::GetRlimitFailed(source) => {
                format!("locked_mem_rlimit_failed: {source} · {}", stage.as_str())
            }
            LockedMemError::InsufficientMemlockLimit {
                required_bytes,
                soft_limit,
                hard_limit,
            } => format!(
                "locked_mem_limit ({required_bytes} bytes > soft {soft_limit}, hard {hard_limit}) · {}",
                stage.as_str()
            ),
            LockedMemError::MlockFailed {
                requested_bytes,
                source,
            } => format!(
                "locked_mem_mlock_failed ({requested_bytes} bytes): {source} · {}",
                stage.as_str()
            ),
        },
    };
    build_view(
        "The file couldn't be opened safely. Nothing was printed. Ask for a new pass.",
        used_up_or_new_pass_instruction(print_used_up),
        detail,
        "Enter a new code",
        ErrorAction::NewCode,
        print_used_up,
        false,
    )
}

fn map_ipp_inner(stage: KioskStage, error: &IppError, print_used_up: bool) -> ErrorView {
    match error {
        IppError::Allowlist(printer_err) => {
            let detail = match printer_err {
                PrinterError::EmptyTarget => {
                    format!("printer_allowlist_empty · {}", stage.as_str())
                }
                PrinterError::InvalidCharacters => {
                    format!("printer_allowlist_invalid_chars · {}", stage.as_str())
                }
                PrinterError::RejectedDestination { target, reason } => format!(
                    "printer_allowlist_rejected ({target}): {reason} · {}",
                    stage.as_str()
                ),
            };
            build_view(
                "This printer can't be used: virtual PDF/XPS printers and this computer are blocked.",
                "Choose a physical network printer on port 631.",
                detail,
                "Choose another printer",
                ErrorAction::ChoosePrinter,
                print_used_up,
                false,
            )
        }
        IppError::InvalidUri { uri, reason } => build_view(
            "This printer can't be used: virtual PDF/XPS printers and this computer are blocked.",
            "Enter a valid printer address such as ipp://192.168.1.50/ipp/print.",
            format!("invalid_ipp_uri ({uri}): {reason} · {}", stage.as_str()),
            "Choose another printer",
            ErrorAction::ChoosePrinter,
            print_used_up,
            false,
        ),
        IppError::CertPinMismatch { expected, actual } => build_view(
            "Printer security certificate changed. Nothing was printed.",
            "Do not print sensitive documents until you verify the printer and clear or update the saved certificate pin in Printer Setup.",
            format!(
                "tls_pin_mismatch (pinned {expected}, got {actual}) · {}",
                stage.as_str()
            ),
            "Check printer",
            ErrorAction::CheckPrinter,
            print_used_up,
            false,
        ),
        IppError::Http(err) => ipp_transport_view(
            format!("ipp_http_error: {err} · {}", stage.as_str()),
            print_used_up,
        ),
        IppError::Protocol(msg) => ipp_transport_view(
            format!("ipp_protocol_error: {msg} · {}", stage.as_str()),
            print_used_up,
        ),
        IppError::ServerStatus {
            status_code,
            message,
        } => {
            let detail = match message {
                Some(msg) => format!(
                    "ipp_status_0x{status_code:04x}: {msg} · {}",
                    stage.as_str()
                ),
                None => format!("ipp_status_0x{status_code:04x} · {}", stage.as_str()),
            };
            ipp_transport_view(detail, print_used_up)
        }
    }
}

fn ipp_transport_view(detail: String, print_used_up: bool) -> ErrorView {
    if print_used_up {
        build_view(
            "The printer didn't take the job. This code is now used up: ask the customer for a new pass, then check the printer.",
            "Memory has been wiped. Make sure the printer is switched on and reachable before retrying.",
            detail,
            "Check printer",
            ErrorAction::CheckPrinter,
            true,
            false,
        )
    } else {
        build_view(
            "Couldn't reach the printer. Check that it's switched on and on the same network.",
            "Nothing was printed. Check the printer connection and address, then try again.",
            detail,
            "Check printer",
            ErrorAction::CheckPrinter,
            false,
            false,
        )
    }
}

fn map_cognito_inner(stage: KioskStage, error: &CognitoError, print_used_up: bool) -> ErrorView {
    let (instruction, detail) = match error {
        CognitoError::MissingCredentials => (
            "Enter the kiosk username and password to continue.",
            format!("cognito_missing_credentials · {}", stage.as_str()),
        ),
        CognitoError::CredentialsFileRead { path, source } => (
            "Couldn't read the saved credentials file. Enter the username and password manually.",
            format!(
                "cognito_creds_file_read ({path}): {source} · {}",
                stage.as_str()
            ),
        ),
        CognitoError::InvalidCredentialsFile { path } => (
            "The credentials file is missing the username or password.",
            format!("cognito_invalid_creds_file ({path}) · {}", stage.as_str()),
        ),
        CognitoError::InvalidJwt(msg) => (
            "The sign-in token wasn't valid. Sign in again.",
            format!("cognito_invalid_jwt: {msg} · {}", stage.as_str()),
        ),
        CognitoError::SubMismatch => (
            "The sign-in tokens didn't match each other. Sign in again.",
            format!("cognito_sub_mismatch · {}", stage.as_str()),
        ),
        CognitoError::InvalidTokenUse(actual) => (
            "Received the wrong type of sign-in token. Sign in again.",
            format!(
                "cognito_invalid_token_use ({actual}) · {}",
                stage.as_str()
            ),
        ),
        CognitoError::NotAuthorized(msg) => (
            "Username or password was rejected. Use the kiosk account, not your personal one.",
            format!("not_authorized: {msg} · {}", stage.as_str()),
        ),
        CognitoError::UserNotConfirmed(msg) => (
            "This kiosk account isn't confirmed yet. Ask the team to finish setup.",
            format!("user_not_confirmed: {msg} · {}", stage.as_str()),
        ),
        CognitoError::UserNotFound(msg) => (
            "No kiosk account matched that username. Check for typos.",
            format!("user_not_found: {msg} · {}", stage.as_str()),
        ),
        CognitoError::PasswordResetRequired(msg) => (
            "This kiosk account needs a password reset. Ask the team.",
            format!("password_reset_required: {msg} · {}", stage.as_str()),
        ),
        CognitoError::ChallengeRequired(challenge) => (
            "This account needs an extra sign-in step. Ask the team to check the kiosk user.",
            format!("challenge_required ({challenge}) · {}", stage.as_str()),
        ),
        CognitoError::ServiceError { code, message } => (
            "The sign-in service returned an error. Try signing in again in a moment.",
            format!(
                "cognito_service_error ({code}): {message} · {}",
                stage.as_str()
            ),
        ),
        CognitoError::MalformedResponse => (
            "The sign-in service sent an incomplete reply. Try signing in again.",
            format!("cognito_malformed_response · {}", stage.as_str()),
        ),
        CognitoError::Http(err) => (
            "Couldn't reach the sign-in service. Check the internet connection and try again.",
            format!("cognito_http_error: {err} · {}", stage.as_str()),
        ),
        CognitoError::Json(err) => (
            "Couldn't read the sign-in service's reply. Try signing in again.",
            format!("cognito_json_error: {err} · {}", stage.as_str()),
        ),
    };

    build_view(
        "Kiosk sign-in failed. Check the username and password.",
        instruction,
        detail,
        "Sign in again",
        ErrorAction::SignInAgain,
        print_used_up,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_http_error() -> reqwest::Error {
        reqwest::Client::new()
            .get("http://[::invalid")
            .build()
            .expect_err("invalid IPv6 URL must fail to build")
    }

    fn sample_json_error() -> serde_json::Error {
        serde_json::from_str::<serde_json::Value>("{").expect_err("invalid JSON must fail")
    }

    #[test]
    fn maps_direct_kiosk_flow_variants() {
        let empty = map_kiosk_error(KioskStage::Validation, &KioskFlowError::EmptyCode, false);
        assert_eq!(empty.headline, "Enter a 6-character pickup code.");
        assert_eq!(empty.action, ErrorAction::RetryCode);
        assert_eq!(empty.next_step_label, "Try again");
        assert!(!empty.print_used_up);
        assert!(!empty.is_soft_warning);

        let cancelled = map_kiosk_error(
            KioskStage::WaitingForApproval,
            &KioskFlowError::Cancelled,
            false,
        );
        assert_eq!(cancelled.headline, "Cancelled. Nothing was printed.");
        assert_eq!(cancelled.action, ErrorAction::NewCode);
        assert_eq!(cancelled.next_step_label, "Enter a new code");
        assert!(!cancelled.print_used_up);
        assert!(cancelled.is_soft_warning);

        let cancelled_after_pickup =
            map_kiosk_error(KioskStage::Download, &KioskFlowError::Cancelled, true);
        assert!(cancelled_after_pickup.print_used_up);
        assert!(cancelled_after_pickup.is_soft_warning);
        assert!(cancelled_after_pickup.instruction.contains("used up"));

        let mismatch = map_kiosk_error(
            KioskStage::Pickup,
            &KioskFlowError::SessionMismatch {
                expected: "s1".to_string(),
                actual: "s2".to_string(),
            },
            true,
        );
        assert_eq!(
            mismatch.headline,
            "The session didn't match. Nothing was printed. Ask for a new pass."
        );
        assert_eq!(mismatch.action, ErrorAction::NewCode);
        assert!(mismatch.print_used_up);
        assert!(!mismatch.is_soft_warning);

        let wipe_fail = map_kiosk_error(
            KioskStage::Wipe,
            &KioskFlowError::WipeVerificationFailed {
                non_zero_remaining: 4,
            },
            false,
        );
        assert_eq!(
            wipe_fail.headline,
            "Wipe check failed. Close the app and tell the team."
        );
        assert_eq!(wipe_fail.action, ErrorAction::CloseApp);
        assert_eq!(wipe_fail.next_step_label, "Close app");
        assert!(wipe_fail.print_used_up);
        assert!(!wipe_fail.is_soft_warning);
    }

    #[test]
    fn maps_ws_variants_and_soft_warnings() {
        let unknown = map_kiosk_error(
            KioskStage::Pair,
            &KioskFlowError::Ws(WsError::UnknownCode),
            false,
        );
        assert_eq!(
            unknown.headline,
            "Code not found. Check the letters with the customer."
        );
        assert_eq!(unknown.action, ErrorAction::RetryCode);
        assert!(!unknown.print_used_up);

        let gone = map_kiosk_error(
            KioskStage::Pair,
            &KioskFlowError::Ws(WsError::SessionGone),
            false,
        );
        assert_eq!(
            gone.headline,
            "This code was already used or has expired. Ask for a new print pass."
        );
        assert_eq!(gone.action, ErrorAction::NewCode);
        assert!(gone.print_used_up);

        let already = map_kiosk_error(
            KioskStage::Pair,
            &KioskFlowError::Ws(WsError::AlreadyPaired),
            false,
        );
        assert_eq!(
            already.headline,
            "Another kiosk has already opened this code."
        );
        assert_eq!(already.action, ErrorAction::NewCode);

        let denied = map_kiosk_error(
            KioskStage::WaitingForApproval,
            &KioskFlowError::Ws(WsError::Denied),
            false,
        );
        assert_eq!(
            denied.headline,
            "The customer cancelled on their phone. Nothing was printed."
        );
        assert_eq!(denied.action, ErrorAction::NextCustomer);
        assert_eq!(denied.next_step_label, "Next customer");
        assert!(denied.is_soft_warning);

        let timed_out = map_kiosk_error(
            KioskStage::WaitingForApproval,
            &KioskFlowError::Ws(WsError::TimedOut),
            false,
        );
        assert_eq!(
            timed_out.headline,
            "No approval in time. Nothing was printed. Ask the customer to try again."
        );
        assert_eq!(timed_out.action, ErrorAction::NewCode);
        assert!(timed_out.is_soft_warning);

        let wrong_id = map_kiosk_error(
            KioskStage::Pair,
            &KioskFlowError::Ws(WsError::WrongIdentity),
            false,
        );
        assert_eq!(
            wrong_id.headline,
            "This kiosk isn't allowed to print this pass."
        );
        assert_eq!(wrong_id.action, ErrorAction::NewCode);

        let disc_before = map_kiosk_error(
            KioskStage::Connect,
            &KioskFlowError::Ws(WsError::Disconnected),
            false,
        );
        assert_eq!(
            disc_before.headline,
            "No internet connection. The job was stopped and memory wiped."
        );
        assert_eq!(disc_before.action, ErrorAction::RetryCode);
        assert!(!disc_before.print_used_up);

        let disc_after = map_kiosk_error(
            KioskStage::Download,
            &KioskFlowError::Ws(WsError::Disconnected),
            true,
        );
        assert!(disc_after.print_used_up);
        assert!(disc_after.instruction.contains("used up"));

        for variant in [
            WsError::InvalidUrl("bad".to_string()),
            WsError::EmptyAccessToken,
            WsError::EmptyCode,
            WsError::EmptyKioskId,
            WsError::InvalidPublicKey("len".to_string()),
            WsError::Connection("drop".to_string()),
            WsError::Protocol("frame".to_string()),
            WsError::SessionMismatch {
                expected: "a".to_string(),
                actual: "b".to_string(),
            },
            WsError::ServerError("boom".to_string()),
        ] {
            let view = map_kiosk_error(KioskStage::Pair, &KioskFlowError::Ws(variant), false);
            assert!(!view.headline.is_empty());
            assert!(!view.technical_detail.is_empty());
        }
    }

    #[test]
    fn maps_pickup_variants_including_forbidden_codes() {
        let wrong_id = map_kiosk_error(
            KioskStage::Pickup,
            &KioskFlowError::Pickup(PickupError::Forbidden {
                error_code: "wrong_identity".to_string(),
                message: "kiosk mismatch".to_string(),
            }),
            false,
        );
        assert_eq!(
            wrong_id.headline,
            "This kiosk isn't allowed to print this pass."
        );
        assert_eq!(wrong_id.action, ErrorAction::NewCode);
        assert!(!wrong_id.is_soft_warning);

        for code in ["policy_deny", "not_approved", "attempt_lockout", "other_deny"] {
            let view = map_kiosk_error(
                KioskStage::Pickup,
                &KioskFlowError::Pickup(PickupError::Forbidden {
                    error_code: code.to_string(),
                    message: "denied".to_string(),
                }),
                false,
            );
            assert_eq!(
                view.headline,
                "Release blocked by the security policy. Ask the customer to make a new pass."
            );
            assert_eq!(view.action, ErrorAction::NewCode);
            assert!(!view.is_soft_warning);
        }

        let unavailable = map_kiosk_error(
            KioskStage::Pickup,
            &KioskFlowError::Pickup(PickupError::Forbidden {
                error_code: "policy_unavailable".to_string(),
                message: "timeout".to_string(),
            }),
            false,
        );
        assert_eq!(
            unavailable.headline,
            "The approval service didn't answer. Try the same code again in a few seconds."
        );
        assert_eq!(unavailable.action, ErrorAction::RetryCode);
        assert_eq!(unavailable.next_step_label, "Try again");
        assert!(unavailable.is_soft_warning);
        assert!(!unavailable.print_used_up);

        let gone = map_kiosk_error(
            KioskStage::Pickup,
            &KioskFlowError::Pickup(PickupError::SessionGone {
                error_code: "session_gone".to_string(),
                message: "consumed".to_string(),
            }),
            false,
        );
        assert_eq!(
            gone.headline,
            "This code was already used or has expired. Ask for a new print pass."
        );
        assert!(gone.print_used_up);

        for variant in [
            PickupError::Unauthorized,
            PickupError::UnknownCode,
            PickupError::RateLimited,
            PickupError::HttpStatus(500, "err".to_string()),
            PickupError::Http(sample_http_error()),
            PickupError::InvalidResponse(sample_json_error()),
            PickupError::DownloadTooLarge {
                max_bytes: 100,
                actual_bytes: 200,
            },
            PickupError::DownloadTooShort {
                min_bytes: 28,
                actual_bytes: 4,
            },
            PickupError::InvalidKeyLength {
                expected: 32,
                actual: 16,
            },
            PickupError::Kwrap(KwrapError::UnwrapFailed),
            PickupError::Crypto(CryptoError::DecryptionFailed),
            PickupError::Crypto(CryptoError::EnvelopeTooShort {
                actual: 10,
                minimum: 28,
            }),
            PickupError::Crypto(CryptoError::LockedMem(LockedMemError::GetRlimitFailed(
                std::io::Error::other("rlimit"),
            ))),
        ] {
            let view =
                map_kiosk_error(KioskStage::Download, &KioskFlowError::Pickup(variant), true);
            assert!(view.print_used_up);
            assert!(!view.headline.is_empty());
        }

        let dl_http = map_kiosk_error(
            KioskStage::Download,
            &KioskFlowError::Pickup(PickupError::HttpStatus(404, "missing".to_string())),
            true,
        );
        assert_eq!(
            dl_http.headline,
            "The file couldn't be opened safely. Nothing was printed. Ask for a new pass."
        );
    }

    #[test]
    fn maps_kwrap_variants() {
        for variant in [
            KwrapError::BadLength {
                expected: 93,
                actual: 10,
            },
            KwrapError::BadVersion(0x02),
            KwrapError::BadBase64,
            KwrapError::LowOrderPoint,
            KwrapError::UnwrapFailed,
            KwrapError::KeyWiped,
            KwrapError::Rng("entropy".to_string()),
        ] {
            let view = map_kiosk_error(KioskStage::Decrypt, &KioskFlowError::Kwrap(variant), true);
            assert_eq!(
                view.headline,
                "The file couldn't be opened safely. Nothing was printed. Ask for a new pass."
            );
            assert_eq!(view.action, ErrorAction::NewCode);
            assert!(view.print_used_up);
        }
    }

    #[test]
    fn maps_ipp_and_probe_variants_respecting_print_used_up() {
        for printer_err in [
            PrinterError::EmptyTarget,
            PrinterError::InvalidCharacters,
            PrinterError::RejectedDestination {
                target: "Microsoft Print to PDF".to_string(),
                reason: "forbidden".to_string(),
            },
        ] {
            let view = map_probe_error(&IppError::Allowlist(printer_err));
            assert_eq!(
                view.headline,
                "This printer can't be used: virtual PDF/XPS printers and this computer are blocked."
            );
            assert_eq!(view.action, ErrorAction::ChoosePrinter);
            assert_eq!(view.next_step_label, "Choose another printer");
            assert!(!view.print_used_up);
        }

        let invalid_uri = map_probe_error(&IppError::InvalidUri {
            uri: "ftp://printer".to_string(),
            reason: "bad scheme".to_string(),
        });
        assert_eq!(invalid_uri.action, ErrorAction::ChoosePrinter);
        assert!(!invalid_uri.print_used_up);

        let before_pickup = map_probe_error(&IppError::Protocol("offline".to_string()));
        assert_eq!(before_pickup.action, ErrorAction::CheckPrinter);
        assert!(!before_pickup.print_used_up);
        assert!(!before_pickup.headline.contains("used up"));

        let after_pickup_http = map_kiosk_error(
            KioskStage::Print,
            &KioskFlowError::Ipp(IppError::Http(sample_http_error())),
            true,
        );
        assert_eq!(
            after_pickup_http.headline,
            "The printer didn't take the job. This code is now used up: ask the customer for a new pass, then check the printer."
        );
        assert_eq!(after_pickup_http.action, ErrorAction::CheckPrinter);
        assert!(after_pickup_http.print_used_up);

        let after_pickup_status = map_kiosk_error(
            KioskStage::Print,
            &KioskFlowError::Ipp(IppError::ServerStatus {
                status_code: 0x0500,
                message: Some("paper jam".to_string()),
            }),
            true,
        );
        assert_eq!(after_pickup_status.action, ErrorAction::CheckPrinter);
        assert!(after_pickup_status.print_used_up);
        assert!(after_pickup_status.technical_detail.contains("0x0500"));
        assert!(after_pickup_status.technical_detail.contains("paper jam"));
    }

    #[test]
    fn maps_cognito_variants() {
        for variant in [
            CognitoError::MissingCredentials,
            CognitoError::CredentialsFileRead {
                path: "/tmp/creds".to_string(),
                source: std::io::Error::new(std::io::ErrorKind::NotFound, "missing"),
            },
            CognitoError::InvalidCredentialsFile {
                path: "/tmp/creds".to_string(),
            },
            CognitoError::InvalidJwt("bad".to_string()),
            CognitoError::SubMismatch,
            CognitoError::InvalidTokenUse("id".to_string()),
            CognitoError::NotAuthorized("bad pw".to_string()),
            CognitoError::UserNotConfirmed("pending".to_string()),
            CognitoError::UserNotFound("nope".to_string()),
            CognitoError::PasswordResetRequired("reset".to_string()),
            CognitoError::ChallengeRequired("NEW_PASSWORD_REQUIRED".to_string()),
            CognitoError::ServiceError {
                code: "InternalError".to_string(),
                message: "oops".to_string(),
            },
            CognitoError::MalformedResponse,
            CognitoError::Http(sample_http_error()),
            CognitoError::Json(sample_json_error()),
        ] {
            let view = map_sign_in_error(&variant);
            assert_eq!(
                view.headline,
                "Kiosk sign-in failed. Check the username and password."
            );
            assert_eq!(view.action, ErrorAction::SignInAgain);
            assert_eq!(view.next_step_label, "Sign in again");
            assert!(!view.print_used_up);
        }
    }

    #[test]
    fn redacts_tokens_and_bearer_headers_from_technical_detail() {
        let ws_err = WsError::Connection(
            "connect failed wss://api.test/prod?role=kiosk&token=super.secret.jwt Authorization: Bearer eyJhbGciOi.payload.sig".to_string(),
        );
        let view = map_kiosk_error(KioskStage::Connect, &KioskFlowError::Ws(ws_err), false);
        assert!(!view.technical_detail.contains("super.secret.jwt"));
        assert!(!view.technical_detail.contains("eyJhbGciOi.payload.sig"));
        assert!(view.technical_detail.contains("token=[REDACTED]"));
        assert!(view.technical_detail.contains("Bearer [REDACTED]"));

        let pickup_err = PickupError::Forbidden {
            error_code: "policy_deny".to_string(),
            message: "rejected Authorization: Bearer my.secret.idtoken url?token=other.tok".to_string(),
        };
        let pview =
            map_kiosk_error(KioskStage::Pickup, &KioskFlowError::Pickup(pickup_err), false);
        assert!(!pview.technical_detail.contains("my.secret.idtoken"));
        assert!(!pview.technical_detail.contains("other.tok"));
        assert!(pview.technical_detail.contains("Bearer [REDACTED]"));
        assert!(pview.technical_detail.contains("token=[REDACTED]"));
    }
}
