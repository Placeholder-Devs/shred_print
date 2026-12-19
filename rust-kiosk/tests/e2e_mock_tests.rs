use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aes_gcm::{AeadInPlace, Aes256Gcm, Key, KeyInit, Nonce};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;

use zerotrace_core::kiosk_flow::{
    run_kiosk_session_with_output, KioskFlowError, KioskSessionOptions,
};
use zerotrace_core::pickup::PickupError;
use zerotrace_core::ws_client::WsError;
use zerotrace_core::{wrap_k_doc, KioskConfig, PrinterClass};

const MOCK_KIOSK_SUB: &str = "11111111-2222-3333-4444-555555555555";
const MOCK_SESSION_ID: &str = "sess-e2e-mock-001";
const MOCK_CODE: &str = "ZT9K2M4P";
const MOCK_PDF_BYTES: &[u8] = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";

fn make_jwt(sub: &str, token_use: &str, exp: u64) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        json!({
            "sub": sub,
            "token_use": token_use,
            "exp": exp,
        })
        .to_string()
        .as_bytes(),
    );
    format!("{header}.{payload}.mock-sig")
}

fn encrypt_zt_envelope(k_doc: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let nonce = [0x42u8; 12];
    let mut buf = plaintext.to_vec();
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(k_doc));
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), b"", &mut buf)
        .expect("encrypt test payload");
    let mut env = Vec::with_capacity(12 + buf.len() + 16);
    env.extend_from_slice(&nonce);
    env.extend_from_slice(&buf);
    env.extend_from_slice(tag.as_slice());
    env
}

struct TempCredsFile {
    path: PathBuf,
}

impl TempCredsFile {
    fn create(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "zt_e2e_{name}_{}_{:?}.env",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::write(
            &path,
            "KIOSK_USERNAME=mock-kiosk-user\nKIOSK_PASSWORD=MockTestPassword123!\n",
        )
        .expect("write temp creds file");
        Self { path }
    }
}

impl Drop for TempCredsFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct HttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> HttpRequest {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).await.expect("read http request");
        assert!(n > 0, "unexpected EOF reading http request");
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head_str = std::str::from_utf8(&raw[..header_end]).expect("utf8 http headers");
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().expect("request line");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut headers = BTreeMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    while raw.len() < header_end + content_length {
        let n = stream.read(&mut chunk).await.expect("read http body");
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }

    let body = raw[header_end..header_end + content_length].to_vec();
    HttpRequest {
        method,
        path,
        headers,
        body,
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .await
        .expect("write response header");
    stream.write_all(body).await.expect("write response body");
}

async fn spawn_mock_cognito(id_token: String, access_token: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind cognito");
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept cognito");
        let req = read_http_request(&mut stream).await;
        assert_eq!(req.method, "POST");
        assert_eq!(
            req.headers.get("x-amz-target").map(String::as_str),
            Some("AWSCognitoIdentityProviderService.InitiateAuth")
        );
        let payload = json!({
            "AuthenticationResult": {
                "IdToken": id_token,
                "AccessToken": access_token,
                "RefreshToken": "mock-refresh-token",
                "ExpiresIn": 3600
            }
        })
        .to_string();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/x-amz-json-1.1",
            payload.as_bytes(),
        )
        .await;
    });

    format!("http://{addr}/")
}

#[derive(Clone, Copy)]
enum WsScenario {
    HappyPath,
    OwnerDeny,
    ApprovalTimeout,
}

async fn spawn_mock_ws(
    expected_access_token: String,
    k_doc: [u8; 32],
    scenario: WsScenario,
    captured_attestation: Arc<Mutex<Option<Value>>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept ws");
        let token_expected = expected_access_token.clone();
        let mut ws = accept_hdr_async(stream, move |req: &Request, resp: Response| {
            let query = req.uri().query().unwrap_or("");
            let pairs: BTreeMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect();
            assert_eq!(pairs.get("role").map(String::as_str), Some("kiosk"));
            assert_eq!(
                pairs.get("token").map(String::as_str),
                Some(token_expected.as_str())
            );
            Ok(resp)
        })
        .await
        .expect("ws handshake");

        // 1. Expect pair
        let pair_txt = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t,
            other => panic!("expected pair text frame, got {other:?}"),
        };
        let pair_json: Value = serde_json::from_str(&pair_txt).unwrap();
        assert_eq!(pair_json["action"], "pair");
        assert_eq!(pair_json["code"], MOCK_CODE);
        assert_eq!(pair_json["kiosk_id"], MOCK_KIOSK_SUB);

        ws.send(Message::Text(
            json!({
                "event": "session.paired",
                "session_id": MOCK_SESSION_ID,
                "kiosk_id": MOCK_KIOSK_SUB
            })
            .to_string(),
        ))
        .await
        .unwrap();

        // 2. Expect kiosk-pubkey
        let pk_txt = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t,
            other => panic!("expected kiosk-pubkey text frame, got {other:?}"),
        };
        let pk_json: Value = serde_json::from_str(&pk_txt).unwrap();
        assert_eq!(pk_json["action"], "kiosk-pubkey");
        assert_eq!(pk_json["printer_class"], "Direct RAM-Only IPP");
        assert_eq!(pk_json["printer_tls_mode"], "ipp_plaintext");
        let pk_b64 = pk_json["pk_kiosk_b64"].as_str().unwrap();
        let pk_bytes: [u8; 32] = B64.decode(pk_b64).unwrap().try_into().unwrap();

        match scenario {
            WsScenario::HappyPath => {
                ws.send(Message::Text(
                    json!({
                        "event": "session.approved",
                        "session_id": MOCK_SESSION_ID
                    })
                    .to_string(),
                ))
                .await
                .unwrap();

                let wrapped = wrap_k_doc(&pk_bytes, &k_doc, MOCK_SESSION_ID).unwrap();
                ws.send(Message::Text(
                    json!({
                        "event": "key.relayed",
                        "session_id": MOCK_SESSION_ID,
                        "wrapped_key_b64": B64.encode(wrapped)
                    })
                    .to_string(),
                ))
                .await
                .unwrap();

                // 3. Expect wipe-attestation
                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        Message::Text(txt) => {
                            let val: Value = serde_json::from_str(&txt).unwrap();
                            if val["action"] == "wipe-attestation" {
                                *captured_attestation.lock().await = Some(val);
                                break;
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            }
            WsScenario::OwnerDeny => {
                ws.send(Message::Text(
                    json!({
                        "event": "session.denied",
                        "session_id": MOCK_SESSION_ID
                    })
                    .to_string(),
                ))
                .await
                .unwrap();
                let _ = ws.next().await;
            }
            WsScenario::ApprovalTimeout => {
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    });

    format!("ws://{addr}/prod")
}

#[derive(Clone, Copy)]
enum PickupScenario {
    HappyPath,
    ReusedCode410,
}

async fn spawn_mock_api_and_s3(
    expected_id_token: String,
    envelope: Vec<u8>,
    scenario: PickupScenario,
    pickup_calls: Arc<AtomicUsize>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind api");
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let base_url_clone = base_url.clone();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let id_tok = expected_id_token.clone();
            let env_bytes = envelope.clone();
            let base = base_url_clone.clone();
            let calls = Arc::clone(&pickup_calls);
            tokio::spawn(async move {
                let req = read_http_request(&mut stream).await;
                if req.method == "POST" && req.path == "/v1/sessions/pickup" {
                    calls.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(
                        req.headers.get("authorization").map(String::as_str),
                        Some(format!("Bearer {id_tok}").as_str())
                    );
                    match scenario {
                        PickupScenario::HappyPath => {
                            let body = json!({
                                "session_id": MOCK_SESSION_ID,
                                "ephemeral_key": format!("ephemeral/{MOCK_SESSION_ID}/job-1.zt"),
                                "ephemeral_get_url": format!("{base}/s3/ephemeral/{MOCK_SESSION_ID}/job-1.zt"),
                                "expires_in": 60
                            })
                            .to_string();
                            write_http_response(
                                &mut stream,
                                200,
                                "OK",
                                "application/json",
                                body.as_bytes(),
                            )
                            .await;
                        }
                        PickupScenario::ReusedCode410 => {
                            let body = json!({
                                "error": "session_gone",
                                "message": "Code/session expired, denied, or already consumed"
                            })
                            .to_string();
                            write_http_response(
                                &mut stream,
                                410,
                                "Gone",
                                "application/json",
                                body.as_bytes(),
                            )
                            .await;
                        }
                    }
                } else if req.method == "GET" && req.path.starts_with("/s3/ephemeral/") {
                    write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "application/octet-stream",
                        &env_bytes,
                    )
                    .await;
                } else {
                    write_http_response(&mut stream, 404, "Not Found", "text/plain", b"not found")
                        .await;
                }
            });
        }
    });

    base_url
}

fn push_ipp_attr(buf: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    buf.push(tag);
    buf.extend_from_slice(&(name.len() as u16).to_be_bytes());
    buf.extend_from_slice(name.as_bytes());
    buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buf.extend_from_slice(value);
}

fn build_ipp_probe_response(request_id: i32) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]); // IPP 2.0, successful-ok
    pkt.extend_from_slice(&request_id.to_be_bytes());
    pkt.push(0x01); // operation attributes
    push_ipp_attr(&mut pkt, 0x47, "attributes-charset", b"utf-8");
    push_ipp_attr(&mut pkt, 0x48, "attributes-natural-language", b"en");
    pkt.push(0x04); // printer attributes
    push_ipp_attr(&mut pkt, 0x42, "printer-name", b"HP_LaserJet_M404_RAM");
    push_ipp_attr(&mut pkt, 0x41, "printer-make-and-model", b"HP LaserJet Pro M404dn");
    push_ipp_attr(&mut pkt, 0x49, "document-format-supported", b"application/pdf");
    pkt.push(0x03); // end of attributes
    pkt
}

fn build_ipp_print_response(request_id: i32, job_id: i32) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&request_id.to_be_bytes());
    pkt.push(0x01);
    push_ipp_attr(&mut pkt, 0x47, "attributes-charset", b"utf-8");
    push_ipp_attr(&mut pkt, 0x48, "attributes-natural-language", b"en");
    pkt.push(0x02);
    push_ipp_attr(&mut pkt, 0x21, "job-id", &job_id.to_be_bytes());
    pkt.push(0x03);
    pkt
}

fn parse_ipp_request_copies_format_and_doc(body: &[u8]) -> (u16, i32, Option<i32>, Option<String>, Vec<u8>) {
    let op_id = u16::from_be_bytes([body[2], body[3]]);
    let req_id = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let mut idx = 8usize;
    let mut copies = None;
    let mut doc_format = None;

    while idx < body.len() {
        let tag = body[idx];
        idx += 1;
        if tag == 0x03 {
            break;
        }
        if tag <= 0x0F {
            continue;
        }
        let name_len = u16::from_be_bytes([body[idx], body[idx + 1]]) as usize;
        idx += 2;
        let name = std::str::from_utf8(&body[idx..idx + name_len])
            .unwrap()
            .to_string();
        idx += name_len;
        let val_len = u16::from_be_bytes([body[idx], body[idx + 1]]) as usize;
        idx += 2;
        let val = &body[idx..idx + val_len];
        idx += val_len;

        if name == "copies" && tag == 0x21 && val.len() == 4 {
            copies = Some(i32::from_be_bytes([val[0], val[1], val[2], val[3]]));
        } else if name == "document-format" {
            doc_format = Some(String::from_utf8_lossy(val).to_string());
        }
    }

    (op_id, req_id, copies, doc_format, body[idx..].to_vec())
}

async fn spawn_mock_ipp(print_calls: Arc<AtomicUsize>, captured_doc: Arc<Mutex<Vec<u8>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ipp");
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let calls = Arc::clone(&print_calls);
            let doc_store = Arc::clone(&captured_doc);
            tokio::spawn(async move {
                let req = read_http_request(&mut stream).await;
                assert_eq!(req.headers.get("content-type").map(String::as_str), Some("application/ipp"));
                let (op_id, req_id, copies, doc_format, payload) =
                    parse_ipp_request_copies_format_and_doc(&req.body);
                match op_id {
                    0x000B => {
                        let resp = build_ipp_probe_response(req_id);
                        write_http_response(&mut stream, 200, "OK", "application/ipp", &resp).await;
                    }
                    0x0002 => {
                        assert_eq!(copies, Some(1), "IPP Print-Job MUST hardcode copies=1");
                        assert_eq!(doc_format.as_deref(), Some("application/pdf"));
                        calls.fetch_add(1, Ordering::SeqCst);
                        *doc_store.lock().await = payload;
                        let resp = build_ipp_print_response(req_id, 77);
                        write_http_response(&mut stream, 200, "OK", "application/ipp", &resp).await;
                    }
                    other => panic!("unexpected IPP op_id 0x{other:04x}"),
                }
            });
        }
    });

    format!("ipp://127.0.0.1:{}/ipp/print", addr.port())
}

/// Mock printer that answers the probe but closes the connection without any reply to the
/// `Print-Job` once it has received the whole job (some printers print and stay silent).
async fn spawn_mock_ipp_silent_print(print_calls: Arc<AtomicUsize>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ipp");
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let calls = Arc::clone(&print_calls);
            tokio::spawn(async move {
                let req = read_http_request(&mut stream).await;
                let (op_id, req_id, copies, _, _) = parse_ipp_request_copies_format_and_doc(&req.body);
                match op_id {
                    0x000B => {
                        let resp = build_ipp_probe_response(req_id);
                        write_http_response(&mut stream, 200, "OK", "application/ipp", &resp).await;
                    }
                    0x0002 => {
                        assert_eq!(copies, Some(1), "IPP Print-Job MUST hardcode copies=1");
                        calls.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.shutdown().await; // no reply at all
                    }
                    other => panic!("unexpected IPP op_id 0x{other:04x}"),
                }
            });
        }
    });

    format!("ipp://127.0.0.1:{}/ipp/print", addr.port())
}

#[tokio::test]
async fn e2e_printer_without_reply_still_wipes_and_attests_as_unconfirmed() {
    let creds_file = TempCredsFile::create("silent");
    let id_token = make_jwt(MOCK_KIOSK_SUB, "id", 4_102_444_800);
    let access_token = make_jwt(MOCK_KIOSK_SUB, "access", 4_102_444_800);
    let k_doc = [0xCDu8; 32];
    let envelope = encrypt_zt_envelope(&k_doc, MOCK_PDF_BYTES);

    let attestation = Arc::new(Mutex::new(None));
    let pickup_calls = Arc::new(AtomicUsize::new(0));
    let print_calls = Arc::new(AtomicUsize::new(0));

    let cognito_ep = spawn_mock_cognito(id_token.clone(), access_token.clone()).await;
    let ws_url = spawn_mock_ws(
        access_token,
        k_doc,
        WsScenario::HappyPath,
        Arc::clone(&attestation),
    )
    .await;
    let http_url = spawn_mock_api_and_s3(
        id_token,
        envelope,
        PickupScenario::HappyPath,
        Arc::clone(&pickup_calls),
    )
    .await;
    let printer_uri = spawn_mock_ipp_silent_print(Arc::clone(&print_calls)).await;

    let config = KioskConfig {
        http_base_url: http_url,
        ws_url,
        cognito_endpoint: cognito_ep,
        printer_uri: printer_uri.clone(),
        allow_local_mock_ipp: true,
        ..KioskConfig::default()
    };
    let opts = KioskSessionOptions {
        code: MOCK_CODE.to_string(),
        printer_uri,
        credentials_file: Some(creds_file.path.clone()),
        allow_local_mock_ipp: true,
        allow_unknown_printer: false,
        use_color: false,
        approval_timeout_secs: 5,
    };

    let mut out = Vec::new();
    let outcome = run_kiosk_session_with_output(&config, &opts, &mut out)
        .await
        .expect("no printer reply after the whole job is not a failure");

    assert_eq!(print_calls.load(Ordering::SeqCst), 1);
    assert!(!outcome.print_result.printer_confirmed, "reported honestly");
    assert_eq!(outcome.print_result.job_id, None);
    assert!(outcome.telemetry.verified_zero);
    assert_eq!(outcome.telemetry.non_zero_remaining, 0);
    assert!(outcome.attestation_sent);
    let att = attestation
        .lock()
        .await
        .clone()
        .expect("mock WS must receive wipe-attestation");
    assert_eq!(att["action"], "wipe-attestation");
    assert_eq!(att["verified_zero"], true);
}

#[tokio::test]
async fn e2e_happy_path_full_kiosk_flow_prints_once_wipes_and_attests() {
    let creds_file = TempCredsFile::create("happy");
    let id_token = make_jwt(MOCK_KIOSK_SUB, "id", 4_102_444_800);
    let access_token = make_jwt(MOCK_KIOSK_SUB, "access", 4_102_444_800);
    let k_doc = [0xABu8; 32];
    let envelope = encrypt_zt_envelope(&k_doc, MOCK_PDF_BYTES);

    let attestation = Arc::new(Mutex::new(None));
    let pickup_calls = Arc::new(AtomicUsize::new(0));
    let print_calls = Arc::new(AtomicUsize::new(0));
    let printed_doc = Arc::new(Mutex::new(Vec::new()));

    let cognito_ep = spawn_mock_cognito(id_token.clone(), access_token.clone()).await;
    let ws_url = spawn_mock_ws(
        access_token,
        k_doc,
        WsScenario::HappyPath,
        Arc::clone(&attestation),
    )
    .await;
    let http_url = spawn_mock_api_and_s3(
        id_token,
        envelope,
        PickupScenario::HappyPath,
        Arc::clone(&pickup_calls),
    )
    .await;
    let printer_uri =
        spawn_mock_ipp(Arc::clone(&print_calls), Arc::clone(&printed_doc)).await;

    let config = KioskConfig {
        http_base_url: http_url,
        ws_url,
        cognito_endpoint: cognito_ep,
        printer_uri: printer_uri.clone(),
        allow_local_mock_ipp: true,
        ..KioskConfig::default()
    };
    let opts = KioskSessionOptions {
        code: MOCK_CODE.to_lowercase(),
        printer_uri,
        credentials_file: Some(creds_file.path.clone()),
        allow_local_mock_ipp: true,
        allow_unknown_printer: false,
        use_color: false,
        approval_timeout_secs: 5,
    };

    let mut out = Vec::new();
    let outcome = run_kiosk_session_with_output(&config, &opts, &mut out)
        .await
        .expect("happy path kiosk flow should succeed");

    assert_eq!(outcome.session_id, MOCK_SESSION_ID);
    assert_eq!(outcome.kiosk_id, MOCK_KIOSK_SUB);
    assert_eq!(outcome.printer.class, PrinterClass::DirectRamOnlyIpp);
    assert_eq!(outcome.print_result.copies, 1);
    assert_eq!(outcome.print_result.document_format, "application/pdf");
    assert_eq!(print_calls.load(Ordering::SeqCst), 1);
    assert_eq!(pickup_calls.load(Ordering::SeqCst), 1);
    assert_eq!(*printed_doc.lock().await, MOCK_PDF_BYTES);

    assert!(outcome.telemetry.verified_zero);
    assert_eq!(outcome.telemetry.non_zero_remaining, 0);
    assert_eq!(outcome.telemetry.wiped_bytes, MOCK_PDF_BYTES.len());
    assert!(outcome.telemetry.post_wipe_hex_sample.iter().all(|&b| b == 0));
    assert!(outcome.attestation_sent);

    let expected_sha = hex::encode(Sha256::digest(MOCK_PDF_BYTES));
    assert_eq!(outcome.telemetry.sha256_hex, expected_sha);

    assert!(outcome
        .pre_wipe_panel
        .contains("[REDACTED — PLAINTEXT HELD IN LOCKED RAM ONLY]"));
    assert!(!outcome.pre_wipe_panel.contains("%PDF-1.4"));
    assert!(outcome.wipe_panel.contains("WIPE_VERIFIED=0x00"));
    assert!(outcome.wipe_panel.contains("00 00 00 00 00 00 00 00"));
    assert!(outcome.wipe_panel.contains("WS WIPE-ATTESTATION: SENT"));

    let att = attestation
        .lock()
        .await
        .clone()
        .expect("mock WS must receive wipe-attestation");
    assert_eq!(att["action"], "wipe-attestation");
    assert_eq!(att["wiped_bytes"], MOCK_PDF_BYTES.len());
    assert_eq!(att["verified_zero"], true);
    assert_eq!(att["sha256_hex"], expected_sha);
}

#[tokio::test]
async fn e2e_chaos_1_owner_deny_aborts_and_never_prints() {
    let creds_file = TempCredsFile::create("deny");
    let id_token = make_jwt(MOCK_KIOSK_SUB, "id", 4_102_444_800);
    let access_token = make_jwt(MOCK_KIOSK_SUB, "access", 4_102_444_800);
    let k_doc = [0x11u8; 32];
    let envelope = encrypt_zt_envelope(&k_doc, MOCK_PDF_BYTES);

    let attestation = Arc::new(Mutex::new(None));
    let pickup_calls = Arc::new(AtomicUsize::new(0));
    let print_calls = Arc::new(AtomicUsize::new(0));
    let printed_doc = Arc::new(Mutex::new(Vec::new()));

    let cognito_ep = spawn_mock_cognito(id_token.clone(), access_token.clone()).await;
    let ws_url = spawn_mock_ws(
        access_token,
        k_doc,
        WsScenario::OwnerDeny,
        Arc::clone(&attestation),
    )
    .await;
    let http_url = spawn_mock_api_and_s3(
        id_token,
        envelope,
        PickupScenario::HappyPath,
        Arc::clone(&pickup_calls),
    )
    .await;
    let printer_uri =
        spawn_mock_ipp(Arc::clone(&print_calls), Arc::clone(&printed_doc)).await;

    let config = KioskConfig {
        http_base_url: http_url,
        ws_url,
        cognito_endpoint: cognito_ep,
        printer_uri: printer_uri.clone(),
        allow_local_mock_ipp: true,
        ..KioskConfig::default()
    };
    let opts = KioskSessionOptions {
        code: MOCK_CODE.to_string(),
        printer_uri,
        credentials_file: Some(creds_file.path.clone()),
        allow_local_mock_ipp: true,
        allow_unknown_printer: false,
        use_color: false,
        approval_timeout_secs: 5,
    };

    let mut out = Vec::new();
    let err = run_kiosk_session_with_output(&config, &opts, &mut out)
        .await
        .expect_err("owner deny must fail flow");
    assert!(matches!(err, KioskFlowError::Ws(WsError::Denied)));
    assert_eq!(pickup_calls.load(Ordering::SeqCst), 0);
    assert_eq!(print_calls.load(Ordering::SeqCst), 0);
    assert!(printed_doc.lock().await.is_empty());
}

#[tokio::test]
async fn e2e_chaos_2_timeout_aborts_cleanly_and_never_prints() {
    let creds_file = TempCredsFile::create("timeout");
    let id_token = make_jwt(MOCK_KIOSK_SUB, "id", 4_102_444_800);
    let access_token = make_jwt(MOCK_KIOSK_SUB, "access", 4_102_444_800);
    let k_doc = [0x22u8; 32];
    let envelope = encrypt_zt_envelope(&k_doc, MOCK_PDF_BYTES);

    let attestation = Arc::new(Mutex::new(None));
    let pickup_calls = Arc::new(AtomicUsize::new(0));
    let print_calls = Arc::new(AtomicUsize::new(0));
    let printed_doc = Arc::new(Mutex::new(Vec::new()));

    let cognito_ep = spawn_mock_cognito(id_token.clone(), access_token.clone()).await;
    let ws_url = spawn_mock_ws(
        access_token,
        k_doc,
        WsScenario::ApprovalTimeout,
        Arc::clone(&attestation),
    )
    .await;
    let http_url = spawn_mock_api_and_s3(
        id_token,
        envelope,
        PickupScenario::HappyPath,
        Arc::clone(&pickup_calls),
    )
    .await;
    let printer_uri =
        spawn_mock_ipp(Arc::clone(&print_calls), Arc::clone(&printed_doc)).await;

    let config = KioskConfig {
        http_base_url: http_url,
        ws_url,
        cognito_endpoint: cognito_ep,
        printer_uri: printer_uri.clone(),
        allow_local_mock_ipp: true,
        ..KioskConfig::default()
    };
    let opts = KioskSessionOptions {
        code: MOCK_CODE.to_string(),
        printer_uri,
        credentials_file: Some(creds_file.path.clone()),
        allow_local_mock_ipp: true,
        allow_unknown_printer: false,
        use_color: false,
        approval_timeout_secs: 1,
    };

    let mut out = Vec::new();
    let err = run_kiosk_session_with_output(&config, &opts, &mut out)
        .await
        .expect_err("timeout must abort cleanly");
    assert!(matches!(err, KioskFlowError::Ws(WsError::TimedOut)));
    assert_eq!(pickup_calls.load(Ordering::SeqCst), 0);
    assert_eq!(print_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn e2e_chaos_3_reused_code_410_blocked_and_never_prints() {
    let creds_file = TempCredsFile::create("reused");
    let id_token = make_jwt(MOCK_KIOSK_SUB, "id", 4_102_444_800);
    let access_token = make_jwt(MOCK_KIOSK_SUB, "access", 4_102_444_800);
    let k_doc = [0x33u8; 32];
    let envelope = encrypt_zt_envelope(&k_doc, MOCK_PDF_BYTES);

    let attestation = Arc::new(Mutex::new(None));
    let pickup_calls = Arc::new(AtomicUsize::new(0));
    let print_calls = Arc::new(AtomicUsize::new(0));
    let printed_doc = Arc::new(Mutex::new(Vec::new()));

    let cognito_ep = spawn_mock_cognito(id_token.clone(), access_token.clone()).await;
    let ws_url = spawn_mock_ws(
        access_token,
        k_doc,
        WsScenario::HappyPath,
        Arc::clone(&attestation),
    )
    .await;
    let http_url = spawn_mock_api_and_s3(
        id_token,
        envelope,
        PickupScenario::ReusedCode410,
        Arc::clone(&pickup_calls),
    )
    .await;
    let printer_uri =
        spawn_mock_ipp(Arc::clone(&print_calls), Arc::clone(&printed_doc)).await;

    let config = KioskConfig {
        http_base_url: http_url,
        ws_url,
        cognito_endpoint: cognito_ep,
        printer_uri: printer_uri.clone(),
        allow_local_mock_ipp: true,
        ..KioskConfig::default()
    };
    let opts = KioskSessionOptions {
        code: MOCK_CODE.to_string(),
        printer_uri,
        credentials_file: Some(creds_file.path.clone()),
        allow_local_mock_ipp: true,
        allow_unknown_printer: false,
        use_color: false,
        approval_timeout_secs: 5,
    };

    let mut out = Vec::new();
    let err = run_kiosk_session_with_output(&config, &opts, &mut out)
        .await
        .expect_err("reused code must be blocked with 410");
    assert!(matches!(
        err,
        KioskFlowError::Pickup(PickupError::SessionGone { .. })
    ));
    assert_eq!(pickup_calls.load(Ordering::SeqCst), 1);
    assert_eq!(print_calls.load(Ordering::SeqCst), 0);
}
