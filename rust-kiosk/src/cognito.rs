//! Cognito User Pool authentication (`USER_PASSWORD_AUTH` / `REFRESH_TOKEN_AUTH`).

use std::fmt;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

const AMZ_JSON_CONTENT_TYPE: &str = "application/x-amz-json-1.1";
const INITIATE_AUTH_TARGET: &str = "AWSCognitoIdentityProviderService.InitiateAuth";

const DEFAULT_DOTENV_CANDIDATES: &[&str] = &[".env", "../.env", "rust-kiosk/.env"];
const DEFAULT_AWS_LOGINS_CANDIDATES: &[&str] = &["AWS_LOGINS.txt", "../AWS_LOGINS.txt"];

/// Errors returned during credential loading, JWT decoding, or Cognito authentication.
#[derive(Debug, Error)]
pub enum CognitoError {
    #[error(
        "missing Cognito kiosk credentials; set KIOSK_USERNAME and KIOSK_PASSWORD \
         (or ZEROTRACE_KIOSK_USERNAME and ZEROTRACE_KIOSK_PASSWORD) in environment variables \
         or a .env file, or pass --credentials-file"
    )]
    MissingCredentials,

    #[error("failed to read credentials file '{path}': {source}")]
    CredentialsFileRead {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("credentials file '{path}' does not contain valid kiosk username and password")]
    InvalidCredentialsFile { path: String },

    #[error("invalid JWT: {0}")]
    InvalidJwt(String),

    #[error("ID token and access token 'sub' claims do not match")]
    SubMismatch,

    #[error("invalid access token 'token_use' claim: expected 'access', got '{0}'")]
    InvalidTokenUse(String),

    #[error("Cognito authentication failed (NotAuthorizedException): {0}")]
    NotAuthorized(String),

    #[error("Cognito user is not confirmed (UserNotConfirmedException): {0}")]
    UserNotConfirmed(String),

    #[error("Cognito user not found (UserNotFoundException): {0}")]
    UserNotFound(String),

    #[error("Cognito password reset required (PasswordResetRequiredException): {0}")]
    PasswordResetRequired(String),

    #[error("Cognito returned challenge '{0}' without AuthenticationResult")]
    ChallengeRequired(String),

    #[error("Cognito error ({code}): {message}")]
    ServiceError { code: String, message: String },

    #[error("Cognito response missing AuthenticationResult or required tokens")]
    MalformedResponse,

    #[error("HTTP request to Cognito failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Decoded Cognito JWT claims needed by the kiosk.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub exp: u64,
    #[serde(default)]
    pub token_use: Option<String>,
}

/// Kiosk Cognito username and zeroized password.
#[derive(Clone, PartialEq, Eq)]
pub struct CognitoCredentials {
    pub username: String,
    pub password: Zeroizing<String>,
}

impl fmt::Debug for CognitoCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CognitoCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Authenticated Cognito token bundle with zeroized token storage and extracted `sub`/`exp`.
#[derive(Clone, PartialEq, Eq)]
pub struct CognitoTokens {
    pub id_token: Zeroizing<String>,
    pub access_token: Zeroizing<String>,
    pub refresh_token: Option<Zeroizing<String>>,
    pub sub: String,
    pub expires_at_epoch: u64,
}

impl fmt::Debug for CognitoTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_refresh = self.refresh_token.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("CognitoTokens")
            .field("id_token", &"[REDACTED]")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &redacted_refresh)
            .field("sub", &self.sub)
            .field("expires_at_epoch", &self.expires_at_epoch)
            .finish()
    }
}

#[derive(Serialize)]
struct InitiateAuthPasswordRequest<'a> {
    #[serde(rename = "AuthFlow")]
    auth_flow: &'static str,
    #[serde(rename = "ClientId")]
    client_id: &'a str,
    #[serde(rename = "AuthParameters")]
    auth_parameters: PasswordAuthParameters<'a>,
}

#[derive(Serialize)]
struct PasswordAuthParameters<'a> {
    #[serde(rename = "USERNAME")]
    username: &'a str,
    #[serde(rename = "PASSWORD")]
    password: &'a str,
}

#[derive(Serialize)]
struct InitiateAuthRefreshRequest<'a> {
    #[serde(rename = "AuthFlow")]
    auth_flow: &'static str,
    #[serde(rename = "ClientId")]
    client_id: &'a str,
    #[serde(rename = "AuthParameters")]
    auth_parameters: RefreshAuthParameters<'a>,
}

#[derive(Serialize)]
struct RefreshAuthParameters<'a> {
    #[serde(rename = "REFRESH_TOKEN")]
    refresh_token: &'a str,
}

#[derive(Deserialize)]
struct InitiateAuthResponse {
    #[serde(rename = "AuthenticationResult")]
    authentication_result: Option<AuthenticationResult>,
    #[serde(rename = "ChallengeName")]
    challenge_name: Option<String>,
}

#[derive(Deserialize)]
struct AuthenticationResult {
    #[serde(rename = "IdToken")]
    id_token: Option<String>,
    #[serde(rename = "AccessToken")]
    access_token: Option<String>,
    #[serde(rename = "RefreshToken")]
    refresh_token: Option<String>,
    #[serde(rename = "ExpiresIn")]
    #[allow(dead_code)]
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct CognitoErrorResponse {
    #[serde(rename = "__type")]
    error_type: Option<String>,
    code: Option<String>,
    message: Option<String>,
    #[serde(rename = "Message")]
    upper_message: Option<String>,
}

/// Loads kiosk Cognito credentials using the following precedence:
///
/// 1. Explicit `file_path` (from `--credentials-file`) if `Some`; fails immediately if unreadable
///    or missing credentials.
/// 2. Process env vars: `ZEROTRACE_KIOSK_USERNAME` + `ZEROTRACE_KIOSK_PASSWORD`, or
///    `KIOSK_USERNAME` + `KIOSK_PASSWORD`.
/// 3. `.env` auto-discovered in order: `./.env`, `../.env`, `rust-kiosk/.env`.
/// 4. Optional fallback: `./AWS_LOGINS.txt` or `../AWS_LOGINS.txt`.
pub fn load_credentials(file_path: Option<&Path>) -> Result<CognitoCredentials, CognitoError> {
    let dotenv_paths: Vec<PathBuf> = DEFAULT_DOTENV_CANDIDATES.iter().map(PathBuf::from).collect();
    let aws_logins_paths: Vec<PathBuf> = DEFAULT_AWS_LOGINS_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .collect();
    load_credentials_with_sources(
        file_path,
        |key| std::env::var(key).ok(),
        &dotenv_paths,
        &aws_logins_paths,
    )
}

fn load_credentials_with_sources<F>(
    file_path: Option<&Path>,
    get_env: F,
    dotenv_candidates: &[PathBuf],
    aws_logins_candidates: &[PathBuf],
) -> Result<CognitoCredentials, CognitoError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(path) = file_path {
        let contents = Zeroizing::new(std::fs::read_to_string(path).map_err(|source| {
            CognitoError::CredentialsFileRead {
                path: path.display().to_string(),
                source,
            }
        })?);
        return parse_credentials_str(&contents).ok_or_else(|| {
            CognitoError::InvalidCredentialsFile {
                path: path.display().to_string(),
            }
        });
    }

    if let Some(creds) = load_from_env(&get_env, "ZEROTRACE_KIOSK_USERNAME", "ZEROTRACE_KIOSK_PASSWORD")
        .or_else(|| load_from_env(&get_env, "KIOSK_USERNAME", "KIOSK_PASSWORD"))
    {
        return Ok(creds);
    }

    for candidate in dotenv_candidates.iter().chain(aws_logins_candidates.iter()) {
        if let Ok(raw) = std::fs::read_to_string(candidate) {
            let contents = Zeroizing::new(raw);
            if let Some(creds) = parse_credentials_str(&contents) {
                return Ok(creds);
            }
        }
    }

    Err(CognitoError::MissingCredentials)
}

fn load_from_env<F>(get_env: &F, user_key: &str, pass_key: &str) -> Option<CognitoCredentials>
where
    F: Fn(&str) -> Option<String>,
{
    let username = get_env(user_key)?;
    let password = Zeroizing::new(get_env(pass_key)?);
    let trimmed_user = username.trim().to_string();
    if trimmed_user.is_empty() || password.is_empty() {
        return None;
    }
    Some(CognitoCredentials {
        username: trimmed_user,
        password,
    })
}

/// Parses kiosk credentials from `.env` or `AWS_LOGINS.txt` contents.
///
/// Only accepts `ZEROTRACE_KIOSK_*`, `KIOSK_*`, and `Kiosk Username:` / `Kiosk Password:` lines,
/// explicitly ignoring generic `username=` / `password=` / `temp password=` entries.
pub fn parse_credentials_str(contents: &str) -> Option<CognitoCredentials> {
    let mut zt_user: Option<String> = None;
    let mut zt_pass: Option<Zeroizing<String>> = None;
    let mut kiosk_user: Option<String> = None;
    let mut kiosk_pass: Option<Zeroizing<String>> = None;
    let mut label_user: Option<String> = None;
    let mut label_pass: Option<Zeroizing<String>> = None;

    for raw_line in contents.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let line = strip_export_prefix(trimmed);

        if let Some(rest) = strip_prefix_ignore_ascii_case(line, "kiosk username:") {
            label_user = parse_value(rest);
            continue;
        }
        if let Some(rest) = strip_prefix_ignore_ascii_case(line, "kiosk password:") {
            label_pass = parse_value(rest).map(Zeroizing::new);
            continue;
        }

        if let Some((raw_key, raw_val)) = line.split_once('=') {
            let key = raw_key.trim();
            match key {
                "ZEROTRACE_KIOSK_USERNAME" => zt_user = parse_value(raw_val),
                "ZEROTRACE_KIOSK_PASSWORD" => zt_pass = parse_value(raw_val).map(Zeroizing::new),
                "KIOSK_USERNAME" => kiosk_user = parse_value(raw_val),
                "KIOSK_PASSWORD" => kiosk_pass = parse_value(raw_val).map(Zeroizing::new),
                _ => {}
            }
        }
    }

    build_pair(zt_user, zt_pass)
        .or_else(|| build_pair(kiosk_user, kiosk_pass))
        .or_else(|| build_pair(label_user, label_pass))
}

fn build_pair(
    username: Option<String>,
    password: Option<Zeroizing<String>>,
) -> Option<CognitoCredentials> {
    match (username, password) {
        (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => Some(CognitoCredentials {
            username: u,
            password: p,
        }),
        _ => None,
    }
}

fn strip_export_prefix(line: &str) -> &str {
    if let Some(rest) = line.strip_prefix("export") {
        if rest.starts_with(char::is_whitespace) {
            return rest.trim_start();
        }
    }
    line
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let prefix_len = prefix.len();
    let head = s.get(..prefix_len)?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix_len..])
    } else {
        None
    }
}

fn parse_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start();
    if trimmed.is_empty() {
        return None;
    }

    let first_char = trimmed.chars().next()?;
    if first_char == '"' || first_char == '\'' {
        let inner = &trimmed[first_char.len_utf8()..];
        let val = if let Some(end_idx) = find_closing_quote(inner, first_char) {
            inner[..end_idx].trim()
        } else {
            trimmed.trim().trim_matches(first_char).trim()
        };
        return (!val.is_empty()).then(|| val.to_string());
    }

    // Only treat '#' as an inline comment when at start or preceded by whitespace,
    // so unquoted passwords containing '#' (e.g. `Pass#1` or `Pass#`) stay intact.
    let mut comment_idx = None;
    let mut prev_ws = true;
    for (idx, ch) in trimmed.char_indices() {
        if ch == '#' && prev_ws {
            comment_idx = Some(idx);
            break;
        }
        prev_ws = ch.is_whitespace();
    }
    let without_comment = match comment_idx {
        Some(idx) => &trimmed[..idx],
        None => trimmed,
    };
    let val = without_comment.trim();
    (!val.is_empty()).then(|| val.to_string())
}

fn find_closing_quote(inner: &str, quote: char) -> Option<usize> {
    if quote == '\'' {
        return inner.find('\'');
    }
    let mut escaped = false;
    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return Some(idx);
        }
    }
    None
}

/// Decodes the payload segment of a JWT without leaking raw token material in errors.
pub fn decode_jwt_claims(jwt: &str) -> Result<JwtClaims, CognitoError> {
    let mut parts = jwt.split('.');
    let header = parts
        .next()
        .ok_or_else(|| CognitoError::InvalidJwt("missing header segment".to_string()))?;
    let payload = parts
        .next()
        .ok_or_else(|| CognitoError::InvalidJwt("missing payload segment".to_string()))?;
    let signature = parts
        .next()
        .ok_or_else(|| CognitoError::InvalidJwt("missing signature segment".to_string()))?;

    if parts.next().is_some() {
        return Err(CognitoError::InvalidJwt(
            "expected exactly 3 dot-separated segments".to_string(),
        ));
    }
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(CognitoError::InvalidJwt(
            "JWT contains empty segment".to_string(),
        ));
    }

    let payload_b64 = payload.trim_end_matches('=');
    let decoded = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| CognitoError::InvalidJwt("invalid base64url payload".to_string()))?;

    let claims: JwtClaims = serde_json::from_slice(&decoded).map_err(|_| {
        CognitoError::InvalidJwt("payload JSON missing required 'sub' or 'exp'".to_string())
    })?;

    if claims.sub.trim().is_empty() {
        return Err(CognitoError::InvalidJwt(
            "JWT 'sub' claim must be non-empty".to_string(),
        ));
    }

    Ok(claims)
}

/// Authenticates a kiosk user against Cognito `InitiateAuth` (`USER_PASSWORD_AUTH`).
pub async fn sign_in_password(
    http: &reqwest::Client,
    endpoint: &str,
    client_id: &str,
    creds: &CognitoCredentials,
) -> Result<CognitoTokens, CognitoError> {
    let payload = InitiateAuthPasswordRequest {
        auth_flow: "USER_PASSWORD_AUTH",
        client_id,
        auth_parameters: PasswordAuthParameters {
            username: &creds.username,
            password: creds.password.as_str(),
        },
    };
    let body = Zeroizing::new(serde_json::to_vec(&payload)?);
    send_initiate_auth(http, endpoint, body.to_vec(), None).await
}

/// Refreshes Cognito tokens via `InitiateAuth` (`REFRESH_TOKEN_AUTH`).
///
/// Retains the existing `refresh_token` if Cognito omits a new `RefreshToken` in the response.
pub async fn refresh_tokens(
    http: &reqwest::Client,
    endpoint: &str,
    client_id: &str,
    refresh_token: &str,
) -> Result<CognitoTokens, CognitoError> {
    let payload = InitiateAuthRefreshRequest {
        auth_flow: "REFRESH_TOKEN_AUTH",
        client_id,
        auth_parameters: RefreshAuthParameters { refresh_token },
    };
    let body = Zeroizing::new(serde_json::to_vec(&payload)?);
    send_initiate_auth(http, endpoint, body.to_vec(), Some(refresh_token)).await
}

async fn send_initiate_auth(
    http: &reqwest::Client,
    endpoint: &str,
    body: Vec<u8>,
    fallback_refresh_token: Option<&str>,
) -> Result<CognitoTokens, CognitoError> {
    let resp = http
        .post(endpoint)
        .header(reqwest::header::CONTENT_TYPE, AMZ_JSON_CONTENT_TYPE)
        .header("X-Amz-Target", INITIATE_AUTH_TARGET)
        .body(body)
        .send()
        .await?;

    let status = resp.status();
    let resp_bytes = Zeroizing::new(resp.bytes().await?.to_vec());

    if !status.is_success() {
        return Err(map_cognito_error(&resp_bytes, status.as_u16()));
    }

    let parsed: InitiateAuthResponse = serde_json::from_slice(&resp_bytes)?;
    if let Some(challenge) = parsed.challenge_name {
        if parsed.authentication_result.is_none() {
            return Err(CognitoError::ChallengeRequired(challenge));
        }
    }

    let auth = parsed
        .authentication_result
        .ok_or(CognitoError::MalformedResponse)?;

    let id_token = Zeroizing::new(auth.id_token.ok_or(CognitoError::MalformedResponse)?);
    let access_token = Zeroizing::new(auth.access_token.ok_or(CognitoError::MalformedResponse)?);
    let refresh_token = auth
        .refresh_token
        .map(Zeroizing::new)
        .or_else(|| fallback_refresh_token.map(|rt| Zeroizing::new(rt.to_string())));

    let id_claims = decode_jwt_claims(&id_token)?;
    let access_claims = decode_jwt_claims(&access_token)?;

    if id_claims.sub != access_claims.sub {
        return Err(CognitoError::SubMismatch);
    }

    if let Some(ref token_use) = access_claims.token_use {
        if token_use != "access" {
            return Err(CognitoError::InvalidTokenUse(token_use.clone()));
        }
    }

    Ok(CognitoTokens {
        id_token,
        access_token,
        refresh_token,
        sub: access_claims.sub,
        expires_at_epoch: id_claims.exp.min(access_claims.exp),
    })
}

fn map_cognito_error(body: &[u8], status_code: u16) -> CognitoError {
    if let Ok(err) = serde_json::from_slice::<CognitoErrorResponse>(body) {
        let raw_code = err
            .error_type
            .or(err.code)
            .unwrap_or_else(|| format!("Http{status_code}"));
        let code = raw_code
            .rsplit('#')
            .next()
            .unwrap_or(&raw_code)
            .split(':')
            .next()
            .unwrap_or(&raw_code)
            .trim()
            .to_string();
        let message = err
            .message
            .or(err.upper_message)
            .unwrap_or_else(|| format!("HTTP status {status_code}"));

        return match code.as_str() {
            "NotAuthorizedException" => CognitoError::NotAuthorized(message),
            "UserNotConfirmedException" => CognitoError::UserNotConfirmed(message),
            "UserNotFoundException" => CognitoError::UserNotFound(message),
            "PasswordResetRequiredException" => CognitoError::PasswordResetRequired(message),
            _ => CognitoError::ServiceError { code, message },
        };
    }

    CognitoError::ServiceError {
        code: format!("Http{status_code}"),
        message: format!("Cognito returned HTTP status {status_code}"),
    }
}
