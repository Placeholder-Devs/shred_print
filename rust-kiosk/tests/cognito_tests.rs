use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use zerotrace_core::cognito::{
    decode_jwt_claims, load_credentials, parse_credentials_str, refresh_tokens, sign_in_password,
    CognitoCredentials, CognitoError, CognitoTokens,
};

static ENV_AND_CWD_LOCK: Mutex<()> = Mutex::new(());

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "zerotrace_cognito_test_{prefix}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct EnvAndCwdGuard<'a> {
    _lock: MutexGuard<'a, ()>,
    prev_cwd: PathBuf,
    prev_env: Vec<(&'static str, Option<String>)>,
}

impl<'a> EnvAndCwdGuard<'a> {
    fn enter(cwd: &Path) -> Self {
        let lock = ENV_AND_CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_cwd = std::env::current_dir().unwrap();
        let keys = [
            "ZEROTRACE_KIOSK_USERNAME",
            "ZEROTRACE_KIOSK_PASSWORD",
            "KIOSK_USERNAME",
            "KIOSK_PASSWORD",
        ];
        let mut prev_env = Vec::with_capacity(keys.len());
        for key in keys {
            prev_env.push((key, std::env::var(key).ok()));
            std::env::remove_var(key);
        }
        std::env::set_current_dir(cwd).unwrap();
        Self {
            _lock: lock,
            prev_cwd,
            prev_env,
        }
    }
}

impl Drop for EnvAndCwdGuard<'_> {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.prev_cwd);
        for (key, val) in &self.prev_env {
            match val {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }
}

fn make_jwt(claims: Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let sig = URL_SAFE_NO_PAD.encode(b"mock-signature");
    format!("{header}.{payload}.{sig}")
}

struct CapturedRequest {
    method_line: String,
    headers: HashMap<String, String>,
    body: Value,
}

async fn spawn_mock_cognito<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
    F: FnOnce(CapturedRequest) -> (u16, Value) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end;
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF before HTTP headers complete");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }

        let header_text = String::from_utf8_lossy(&buf[..header_end]);
        let mut lines = header_text.split("\r\n");
        let method_line = lines.next().unwrap_or_default().to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = socket.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF before HTTP body complete");
            buf.extend_from_slice(&tmp[..n]);
        }

        let body_bytes = &buf[header_end..header_end + content_len];
        let body: Value = serde_json::from_slice(body_bytes).unwrap();
        let (status, resp_json) = handler(CapturedRequest {
            method_line,
            headers,
            body,
        });
        let resp_body = serde_json::to_vec(&resp_json).unwrap();
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            _ => "Error",
        };
        let resp_head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
        );
        socket.write_all(resp_head.as_bytes()).await.unwrap();
        socket.write_all(&resp_body).await.unwrap();
    });

    (format!("http://{addr}/"), handle)
}

#[tokio::test]
async fn sign_in_password_happy_path_verifies_headers_body_and_claims() {
    let id_jwt = make_jwt(json!({
        "sub": "kiosk-sub-123",
        "exp": 1_800_000_100u64,
        "token_use": "id"
    }));
    let access_jwt = make_jwt(json!({
        "sub": "kiosk-sub-123",
        "exp": 1_800_000_000u64,
        "token_use": "access"
    }));
    let expected_id = id_jwt.clone();
    let expected_access = access_jwt.clone();

    let (endpoint, server) = spawn_mock_cognito(move |req| {
        assert!(req.method_line.starts_with("POST / HTTP/1.1"));
        assert_eq!(
            req.headers.get("content-type").map(String::as_str),
            Some("application/x-amz-json-1.1")
        );
        assert_eq!(
            req.headers.get("x-amz-target").map(String::as_str),
            Some("AWSCognitoIdentityProviderService.InitiateAuth")
        );
        assert_eq!(req.body["AuthFlow"], "USER_PASSWORD_AUTH");
        assert_eq!(req.body["ClientId"], "test-client-id");
        assert_eq!(req.body["AuthParameters"]["USERNAME"], "kiosk-01");
        assert_eq!(
            req.body["AuthParameters"]["PASSWORD"],
            "SuperSecretPass!42"
        );

        (
            200,
            json!({
                "AuthenticationResult": {
                    "IdToken": expected_id,
                    "AccessToken": expected_access,
                    "RefreshToken": "refresh-tok-xyz",
                    "ExpiresIn": 3600
                }
            }),
        )
    })
    .await;

    let http = reqwest::Client::new();
    let creds = CognitoCredentials {
        username: "kiosk-01".to_string(),
        password: Zeroizing::new("SuperSecretPass!42".to_string()),
    };

    let tokens = sign_in_password(&http, &endpoint, "test-client-id", &creds)
        .await
        .expect("sign_in_password should succeed");
    server.await.unwrap();

    assert_eq!(tokens.sub, "kiosk-sub-123");
    assert_eq!(tokens.expires_at_epoch, 1_800_000_000);
    assert_eq!(tokens.id_token.as_str(), id_jwt);
    assert_eq!(tokens.access_token.as_str(), access_jwt);
    assert_eq!(
        tokens.refresh_token.as_ref().map(|s| s.as_str()),
        Some("refresh-tok-xyz")
    );
}

#[tokio::test]
async fn refresh_tokens_happy_path_keeps_existing_refresh_token_when_omitted() {
    let id_jwt = make_jwt(json!({
        "sub": "kiosk-sub-999",
        "exp": 1_900_000_000u64,
        "token_use": "id"
    }));
    let access_jwt = make_jwt(json!({
        "sub": "kiosk-sub-999",
        "exp": 1_900_000_000u64,
        "token_use": "access"
    }));
    let expected_id = id_jwt.clone();
    let expected_access = access_jwt.clone();

    let (endpoint, server) = spawn_mock_cognito(move |req| {
        assert_eq!(
            req.headers.get("x-amz-target").map(String::as_str),
            Some("AWSCognitoIdentityProviderService.InitiateAuth")
        );
        assert_eq!(req.body["AuthFlow"], "REFRESH_TOKEN_AUTH");
        assert_eq!(req.body["ClientId"], "test-client-id");
        assert_eq!(
            req.body["AuthParameters"]["REFRESH_TOKEN"],
            "original-refresh-token"
        );

        (
            200,
            json!({
                "AuthenticationResult": {
                    "IdToken": expected_id,
                    "AccessToken": expected_access,
                    "ExpiresIn": 3600
                }
            }),
        )
    })
    .await;

    let http = reqwest::Client::new();
    let tokens = refresh_tokens(&http, &endpoint, "test-client-id", "original-refresh-token")
        .await
        .expect("refresh_tokens should succeed");
    server.await.unwrap();

    assert_eq!(tokens.sub, "kiosk-sub-999");
    assert_eq!(tokens.id_token.as_str(), id_jwt);
    assert_eq!(tokens.access_token.as_str(), access_jwt);
    assert_eq!(
        tokens.refresh_token.as_ref().map(|s| s.as_str()),
        Some("original-refresh-token")
    );
}

#[tokio::test]
async fn cognito_error_responses_map_to_typed_variants_without_leaking_password() {
    let cases = [
        (
            json!({
                "__type": "com.amazonaws.cognito.identity.idp#NotAuthorizedException",
                "message": "Incorrect username or password."
            }),
            "NotAuthorized",
        ),
        (
            json!({
                "__type": "UserNotConfirmedException",
                "message": "User is not confirmed."
            }),
            "UserNotConfirmed",
        ),
        (
            json!({
                "code": "UserNotFoundException",
                "message": "User does not exist."
            }),
            "UserNotFound",
        ),
        (
            json!({
                "__type": "PasswordResetRequiredException",
                "message": "Password reset required for the user"
            }),
            "PasswordResetRequired",
        ),
    ];

    let secret_pw = "DoNotLeakThisPassword!88";
    let creds = CognitoCredentials {
        username: "kiosk-err".to_string(),
        password: Zeroizing::new(secret_pw.to_string()),
    };
    let http = reqwest::Client::new();

    for (err_body, expected_kind) in cases {
        let (endpoint, server) = spawn_mock_cognito(move |_| (400, err_body)).await;
        let err = sign_in_password(&http, &endpoint, "cid", &creds)
            .await
            .expect_err("expected Cognito error");
        server.await.unwrap();

        match (expected_kind, &err) {
            ("NotAuthorized", CognitoError::NotAuthorized(_)) => {}
            ("UserNotConfirmed", CognitoError::UserNotConfirmed(_)) => {}
            ("UserNotFound", CognitoError::UserNotFound(_)) => {}
            ("PasswordResetRequired", CognitoError::PasswordResetRequired(_)) => {}
            other => panic!("unexpected error mapping: {other:?}"),
        }

        let err_display = err.to_string();
        let err_debug = format!("{err:?}");
        assert!(!err_display.contains(secret_pw));
        assert!(!err_debug.contains(secret_pw));
    }
}

#[tokio::test]
async fn sub_mismatch_and_wrong_token_use_are_rejected() {
    let http = reqwest::Client::new();
    let creds = CognitoCredentials {
        username: "kiosk-sub".to_string(),
        password: Zeroizing::new("Pass1234!".to_string()),
    };

    // Case 1: sub mismatch
    let id_jwt = make_jwt(json!({ "sub": "sub-a", "exp": 1_800_000_000u64, "token_use": "id" }));
    let access_jwt =
        make_jwt(json!({ "sub": "sub-b", "exp": 1_800_000_000u64, "token_use": "access" }));
    let (endpoint, server) = spawn_mock_cognito(move |_| {
        (
            200,
            json!({
                "AuthenticationResult": {
                    "IdToken": id_jwt,
                    "AccessToken": access_jwt
                }
            }),
        )
    })
    .await;

    let err = sign_in_password(&http, &endpoint, "cid", &creds)
        .await
        .unwrap_err();
    server.await.unwrap();
    assert!(matches!(err, CognitoError::SubMismatch));

    // Case 2: access token has wrong token_use
    let id_jwt = make_jwt(json!({ "sub": "sub-a", "exp": 1_800_000_000u64, "token_use": "id" }));
    let bad_access_jwt =
        make_jwt(json!({ "sub": "sub-a", "exp": 1_800_000_000u64, "token_use": "id" }));
    let (endpoint, server) = spawn_mock_cognito(move |_| {
        (
            200,
            json!({
                "AuthenticationResult": {
                    "IdToken": id_jwt,
                    "AccessToken": bad_access_jwt
                }
            }),
        )
    })
    .await;

    let err = sign_in_password(&http, &endpoint, "cid", &creds)
        .await
        .unwrap_err();
    server.await.unwrap();
    assert!(matches!(err, CognitoError::InvalidTokenUse(ref v) if v == "id"));
}

#[test]
fn decode_jwt_claims_validates_structure_and_fields() {
    let jwt = make_jwt(json!({
        "sub": "abc-123",
        "exp": 1_750_000_000u64,
        "token_use": "access"
    }));
    let claims = decode_jwt_claims(&jwt).unwrap();
    assert_eq!(claims.sub, "abc-123");
    assert_eq!(claims.exp, 1_750_000_000);
    assert_eq!(claims.token_use.as_deref(), Some("access"));

    // Padded payload segment should still decode cleanly.
    let padded_payload = format!(
        "{}=",
        URL_SAFE_NO_PAD.encode(br#"{"sub":"u1","exp":42}"#)
    );
    let padded_jwt = format!("hdr.{padded_payload}.sig");
    let padded_claims = decode_jwt_claims(&padded_jwt).unwrap();
    assert_eq!(padded_claims.sub, "u1");
    assert_eq!(padded_claims.exp, 42);
    assert_eq!(padded_claims.token_use, None);

    for bad in [
        "only.two",
        "a.b.c.d",
        "hdr..sig",
        "hdr.!!!not-base64!!!.sig",
        &make_jwt(json!({ "sub": "", "exp": 123 })),
        &make_jwt(json!({ "exp": 123 })),
        &make_jwt(json!({ "sub": "valid-sub" })),
    ] {
        let err = decode_jwt_claims(bad).unwrap_err();
        assert!(matches!(err, CognitoError::InvalidJwt(_)));
        assert!(!err.to_string().contains(bad));
    }
}

#[test]
fn parse_credentials_supports_dotenv_and_aws_logins_while_ignoring_iam_console_lines() {
    // 1. export + quotes + inline unquoted comments + quoted '#'
    let dotenv = r#"
        # Full-line comment
        export KIOSK_USERNAME="kiosk-shop-1" # inline comment
        KIOSK_PASSWORD='Pass#WithHash!99'   # another comment
    "#;
    let creds = parse_credentials_str(dotenv).unwrap();
    assert_eq!(creds.username, "kiosk-shop-1");
    assert_eq!(creds.password.as_str(), "Pass#WithHash!99");

    // 2. ZEROTRACE_KIOSK_* takes precedence over KIOSK_*
    let zt_override = r#"
        KIOSK_USERNAME=fallback-user
        KIOSK_PASSWORD=fallback-pass
        export ZEROTRACE_KIOSK_USERNAME=primary-kiosk
        ZEROTRACE_KIOSK_PASSWORD="Primary#Pass1"
    "#;
    let creds = parse_credentials_str(zt_override).unwrap();
    assert_eq!(creds.username, "primary-kiosk");
    assert_eq!(creds.password.as_str(), "Primary#Pass1");

    // 3. IAM console block alone MUST NEVER be parsed as kiosk credentials
    let iam_only = r#"
        AWS IAM Console: https://123456789012.signin.aws.amazon.com/console
        username = iam-student-user
        temp password = TempConsolePassword!1
        password = AnotherGenericPassword!2
    "#;
    assert!(parse_credentials_str(iam_only).is_none());

    // 4. AWS_LOGINS.txt with IAM console block + Kiosk Username / Kiosk Password lines
    let aws_logins = r#"
        AWS IAM Console: https://123456789012.signin.aws.amazon.com/console
        username = iam-student-user
        temp password = TempConsolePassword!1

        # Cognito Kiosk Account
        Kiosk Username: kiosk-cognito-user # demo printer
        Kiosk Password: "Cognito#KioskPass1!"
    "#;
    let creds = parse_credentials_str(aws_logins).unwrap();
    assert_eq!(creds.username, "kiosk-cognito-user");
    assert_eq!(creds.password.as_str(), "Cognito#KioskPass1!");

    // 5. Unquoted passwords containing '#' without preceding whitespace are preserved
    let unquoted_hash = "KIOSK_USERNAME=kiosk-raw\nKIOSK_PASSWORD=Raw#Pass#   # trailing comment\n";
    let creds = parse_credentials_str(unquoted_hash).unwrap();
    assert_eq!(creds.username, "kiosk-raw");
    assert_eq!(creds.password.as_str(), "Raw#Pass#");
}

#[test]
fn load_credentials_respects_priority_and_explicit_file_errors() {
    let temp = TempDirGuard::new("precedence");
    let root = temp.path();
    let subdir = root.join("rust-kiosk");
    fs::create_dir_all(&subdir).unwrap();

    let _guard = EnvAndCwdGuard::enter(&subdir);

    // 1. Nothing exists anywhere -> MissingCredentials with helpful instructions
    let err = load_credentials(None).unwrap_err();
    assert!(matches!(err, CognitoError::MissingCredentials));
    let msg = err.to_string();
    assert!(msg.contains("KIOSK_USERNAME"));
    assert!(msg.contains("KIOSK_PASSWORD"));

    // 2. Fallback order: ../AWS_LOGINS.txt -> ./AWS_LOGINS.txt -> rust-kiosk/.env -> ../.env -> ./.env
    fs::write(
        root.join("AWS_LOGINS.txt"),
        "username = iam-admin\ntemp password = Bad!1\nKiosk Username: from-parent-logins\nKiosk Password: p1\n",
    )
    .unwrap();
    assert_eq!(load_credentials(None).unwrap().username, "from-parent-logins");

    fs::write(
        subdir.join("AWS_LOGINS.txt"),
        "Kiosk Username: from-local-logins\nKiosk Password: p2\n",
    )
    .unwrap();
    assert_eq!(load_credentials(None).unwrap().username, "from-local-logins");

    fs::write(
        root.join(".env"),
        "KIOSK_USERNAME=from-parent-dotenv\nKIOSK_PASSWORD=p3\n",
    )
    .unwrap();
    assert_eq!(load_credentials(None).unwrap().username, "from-parent-dotenv");

    fs::write(
        subdir.join(".env"),
        "KIOSK_USERNAME=from-local-dotenv\nKIOSK_PASSWORD=p4\n",
    )
    .unwrap();
    assert_eq!(load_credentials(None).unwrap().username, "from-local-dotenv");

    // 3. Process env vars override .env files
    std::env::set_var("KIOSK_USERNAME", "from-kiosk-env");
    std::env::set_var("KIOSK_PASSWORD", "p5");
    assert_eq!(load_credentials(None).unwrap().username, "from-kiosk-env");

    std::env::set_var("ZEROTRACE_KIOSK_USERNAME", "from-zt-env");
    std::env::set_var("ZEROTRACE_KIOSK_PASSWORD", "p6");
    assert_eq!(load_credentials(None).unwrap().username, "from-zt-env");

    // 4. Explicit --credentials-file overrides env vars, and errors without fallback if missing/invalid
    let explicit_ok = root.join("explicit.env");
    fs::write(
        &explicit_ok,
        "KIOSK_USERNAME=from-explicit\nKIOSK_PASSWORD=p7\n",
    )
    .unwrap();
    assert_eq!(
        load_credentials(Some(&explicit_ok)).unwrap().username,
        "from-explicit"
    );

    let explicit_missing = root.join("does-not-exist.env");
    let err = load_credentials(Some(&explicit_missing)).unwrap_err();
    assert!(matches!(err, CognitoError::CredentialsFileRead { .. }));

    let explicit_empty = root.join("iam-only.txt");
    fs::write(&explicit_empty, "username = iam\ntemp password = x\n").unwrap();
    let err = load_credentials(Some(&explicit_empty)).unwrap_err();
    assert!(matches!(err, CognitoError::InvalidCredentialsFile { .. }));
}

#[test]
fn debug_redaction_never_leaks_passwords_or_tokens() {
    let secret_pw = "UltraSecretPassword!777";
    let secret_id = "eyJ.id-token-secret-payload.sig";
    let secret_access = "eyJ.access-token-secret-payload.sig";
    let secret_refresh = "refresh-token-secret-value";

    let creds = CognitoCredentials {
        username: "kiosk-debug".to_string(),
        password: Zeroizing::new(secret_pw.to_string()),
    };
    let creds_dbg = format!("{creds:?}");
    assert!(creds_dbg.contains("[REDACTED]"));
    assert!(creds_dbg.contains("kiosk-debug"));
    assert!(!creds_dbg.contains(secret_pw));

    let tokens = CognitoTokens {
        id_token: Zeroizing::new(secret_id.to_string()),
        access_token: Zeroizing::new(secret_access.to_string()),
        refresh_token: Some(Zeroizing::new(secret_refresh.to_string())),
        sub: "sub-debug-1".to_string(),
        expires_at_epoch: 1_800_000_000,
    };
    let tokens_dbg = format!("{tokens:?}");
    assert!(tokens_dbg.contains("[REDACTED]"));
    assert!(tokens_dbg.contains("sub-debug-1"));
    assert!(!tokens_dbg.contains(secret_id));
    assert!(!tokens_dbg.contains(secret_access));
    assert!(!tokens_dbg.contains(secret_refresh));
}
