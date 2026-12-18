//! Integration tests for `zerotrace_core::pickup` against a local mock HTTP server
//! and the frozen reference vectors in `docs/kwrap_test_vector.json` and `docs/test_vector.json`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use aes_gcm::{AeadInPlace, Aes256Gcm, Key, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use zerotrace_core::pickup::{
    download_ephemeral_ciphertext, request_pickup, unwrap_and_decrypt_in_ram, PickupError,
};
use zerotrace_core::{wrap_k_doc, KioskKeypair, KwrapError, MIN_ENVELOPE_LEN};

#[derive(Debug, Deserialize)]
struct KwrapVector {
    kiosk_sk_hex: String,
    session_id: String,
    wrapped_key_b64: String,
}

#[derive(Debug, Deserialize)]
struct Day1Vector {
    plaintext_hex: String,
    plaintext_utf8: String,
    envelope_hex: String,
}

fn kwrap_vector() -> KwrapVector {
    serde_json::from_str(include_str!("../../docs/kwrap_test_vector.json"))
        .expect("valid kwrap test vector")
}

fn day1_vector() -> Day1Vector {
    serde_json::from_str(include_str!("../../docs/test_vector.json"))
        .expect("valid day-1 test vector")
}

fn arr<const N: usize>(hex_str: &str) -> [u8; N] {
    hex::decode(hex_str)
        .expect("valid hex")
        .try_into()
        .expect("exact length")
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct MockHttpResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body_chunks: Vec<Vec<u8>>,
    chunked: bool,
}

impl MockHttpResponse {
    fn json(status: u16, reason: &'static str, json_body: serde_json::Value) -> Self {
        let bytes = serde_json::to_vec(&json_body).expect("serialize json");
        Self {
            status,
            reason,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body_chunks: vec![bytes],
            chunked: false,
        }
    }

    fn binary(status: u16, reason: &'static str, bytes: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            headers: vec![(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            )],
            body_chunks: vec![bytes],
            chunked: false,
        }
    }

    fn chunked_binary(status: u16, reason: &'static str, chunks: Vec<Vec<u8>>) -> Self {
        Self {
            status,
            reason,
            headers: vec![(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            )],
            body_chunks: chunks,
            chunked: true,
        }
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> RecordedRequest {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.expect("read request");
        assert!(n > 0, "unexpected EOF while reading headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().expect("request line");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().expect("method").to_string();
    let path = parts.next().expect("path").to_string();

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

    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut tmp).await.expect("read body");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body = buf[body_start..body_start + content_len].to_vec();
    RecordedRequest {
        method,
        path,
        headers,
        body,
    }
}

async fn write_http_response(stream: &mut tokio::net::TcpStream, resp: &MockHttpResponse) {
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    for (k, v) in &resp.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("Connection: close\r\n");

    if resp.chunked {
        head.push_str("Transfer-Encoding: chunked\r\n\r\n");
        stream.write_all(head.as_bytes()).await.expect("write head");
        for chunk in &resp.body_chunks {
            if chunk.is_empty() {
                continue;
            }
            let size_line = format!("{:x}\r\n", chunk.len());
            stream
                .write_all(size_line.as_bytes())
                .await
                .expect("write chunk size");
            stream.write_all(chunk).await.expect("write chunk data");
            stream.write_all(b"\r\n").await.expect("write chunk crlf");
        }
        stream.write_all(b"0\r\n\r\n").await.expect("write end chunk");
    } else {
        let total_len: usize = resp.body_chunks.iter().map(Vec::len).sum();
        head.push_str(&format!("Content-Length: {total_len}\r\n\r\n"));
        stream.write_all(head.as_bytes()).await.expect("write head");
        for chunk in &resp.body_chunks {
            stream.write_all(chunk).await.expect("write body");
        }
    }
    stream.flush().await.expect("flush");
}

async fn spawn_mock_server<F>(handler: F) -> (String, Arc<Mutex<Vec<RecordedRequest>>>)
where
    F: Fn(&RecordedRequest) -> MockHttpResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local mock server");
    let addr = listener.local_addr().expect("local addr");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let recorded = Arc::clone(&recorded_clone);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let req = read_http_request(&mut stream).await;
                let resp = handler(&req);
                recorded.lock().expect("lock recorded").push(req);
                write_http_response(&mut stream, &resp).await;
            });
        }
    });

    (format!("http://{addr}"), recorded)
}

#[tokio::test]
async fn happy_path_pickup_download_unwrap_decrypt_and_wipe() {
    let tv = kwrap_vector();
    let d1 = day1_vector();
    let envelope = hex::decode(&d1.envelope_hex).expect("envelope hex");

    let session_id_for_route = tv.session_id.clone();
    let envelope_for_route = envelope.clone();

    let (base_url, recorded) = spawn_mock_server(move |req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/v1/sessions/pickup") => {
            let host = req.headers.get("host").expect("host header");
            MockHttpResponse::json(
                200,
                "OK",
                serde_json::json!({
                    "session_id": session_id_for_route,
                    "ephemeral_key": format!("ephemeral/{}/job-1.zt", session_id_for_route),
                    "ephemeral_get_url": format!("http://{host}/ephemeral/job-1.zt"),
                    "expires_in": 60
                }),
            )
        }
        ("GET", "/ephemeral/job-1.zt") => {
            let mid = envelope_for_route.len() / 2;
            MockHttpResponse::chunked_binary(
                200,
                "OK",
                vec![
                    envelope_for_route[..mid].to_vec(),
                    envelope_for_route[mid..].to_vec(),
                ],
            )
        }
        _ => MockHttpResponse::json(404, "Not Found", serde_json::json!({"error": "not_found"})),
    })
    .await;

    let http = reqwest::Client::new();
    // Trailing slash on base URL must be trimmed cleanly.
    let base_with_slash = format!("{base_url}/");
    let pickup = request_pickup(&http, &base_with_slash, "id-token-xyz", "  zt7k9m2p ", "kiosk-01")
        .await
        .expect("pickup succeeds");

    assert_eq!(pickup.session_id, tv.session_id);
    assert_eq!(
        pickup.ephemeral_key,
        format!("ephemeral/{}/job-1.zt", tv.session_id)
    );
    assert_eq!(pickup.expires_in, 60);

    let mut ciphertext =
        download_ephemeral_ciphertext(&http, &pickup.ephemeral_get_url, 1024 * 1024)
            .await
            .expect("download succeeds");
    assert_eq!(ciphertext.as_slice(), envelope.as_slice());

    let mut kp = KioskKeypair::from_secret_bytes(&arr::<32>(&tv.kiosk_sk_hex));
    let expected_kp_pinned = kp.key_pinned();

    let mut job = unwrap_and_decrypt_in_ram(
        &mut kp,
        &tv.wrapped_key_b64,
        &pickup.session_id,
        &mut ciphertext,
    )
    .expect("unwrap and decrypt succeeds");

    // Ciphertext must be zeroed immediately upon return from unwrap_and_decrypt_in_ram.
    assert!(
        ciphertext.iter().all(|&b| b == 0x00),
        "ciphertext buffer must be zeroized"
    );

    let expected_pt = hex::decode(&d1.plaintext_hex).expect("plaintext hex");
    let expected_sha256 = hex::encode(Sha256::digest(&expected_pt));
    assert_eq!(job.plaintext().as_slice(), expected_pt.as_slice());
    assert_eq!(job.byte_len(), expected_pt.len());
    assert_eq!(job.sha256_hex(), expected_sha256);
    assert!(job.buffer_addr_hex().starts_with("0x"));
    assert_eq!(job.key_pinned(), expected_kp_pinned);
    assert_eq!(job.buffer_pinned(), job.plaintext().has_os_mlock());

    // Custom Debug must redact plaintext.
    let dbg = format!("{job:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(&d1.plaintext_utf8));
    assert!(!dbg.contains(&d1.plaintext_hex));

    // Verify request headers & JSON body sent to /v1/sessions/pickup.
    {
        let reqs = recorded.lock().expect("lock recorded");
        assert_eq!(reqs.len(), 2);
        let pickup_req = &reqs[0];
        assert_eq!(pickup_req.method, "POST");
        assert_eq!(pickup_req.path, "/v1/sessions/pickup");
        assert_eq!(
            pickup_req.headers.get("authorization").map(String::as_str),
            Some("Bearer id-token-xyz")
        );
        let sent_json: serde_json::Value =
            serde_json::from_slice(&pickup_req.body).expect("valid request json");
        assert_eq!(sent_json["code"], "ZT7K9M2P");
        assert_eq!(sent_json["kiosk_id"], "kiosk-01");
    }

    let telemetry = job.wipe_and_build_telemetry(&mut kp, &pickup.session_id, "kiosk-01");
    assert_eq!(telemetry.session_id, pickup.session_id);
    assert_eq!(telemetry.kiosk_id, "kiosk-01");
    assert_eq!(telemetry.wiped_bytes, expected_pt.len());
    assert!(telemetry.verified_zero);
    assert_eq!(telemetry.non_zero_remaining, 0);
    assert_eq!(telemetry.post_wipe_hex_sample.len(), expected_pt.len());
    assert!(telemetry.post_wipe_hex_sample.iter().all(|&b| b == 0x00));
    assert_eq!(telemetry.sha256_hex, expected_sha256);
    assert_eq!(telemetry.key_pinned, expected_kp_pinned);
    assert_eq!(telemetry.buffer_pinned, job.buffer_pinned());
    assert!(job.plaintext().as_slice().iter().all(|&b| b == 0x00));

    // Keypair must also be wiped and reject subsequent unwraps.
    assert_eq!(
        kp.unwrap_k_doc_b64(&tv.wrapped_key_b64, &tv.session_id)
            .unwrap_err(),
        KwrapError::KeyWiped
    );
}

#[tokio::test]
async fn request_pickup_maps_http_error_statuses_strictly() {
    let cases: Vec<(u16, &'static str, serde_json::Value)> = vec![
        (
            401,
            "Unauthorized",
            serde_json::json!({"error": "unauthorized", "message": "Valid authentication is required"}),
        ),
        (
            403,
            "Forbidden",
            serde_json::json!({"error": "not_approved", "message": "Owner approval is required before pickup"}),
        ),
        (
            403,
            "Forbidden",
            serde_json::json!({"error": "wrong_identity", "message": "Kiosk identity does not match session"}),
        ),
        (
            404,
            "Not Found",
            serde_json::json!({"error": "unknown_code", "message": "Unknown release code"}),
        ),
        (
            410,
            "Gone",
            serde_json::json!({"error": "session_gone", "message": "Code/session expired, denied, or already consumed"}),
        ),
        (
            429,
            "Too Many Requests",
            serde_json::json!({"error": "rate_limited", "message": "Slow down"}),
        ),
        (
            502,
            "Bad Gateway",
            serde_json::json!({"error": "upstream_error", "message": "gateway hiccup"}),
        ),
    ];

    let idx = Arc::new(Mutex::new(0usize));
    let cases_clone = cases.clone();
    let idx_clone = Arc::clone(&idx);

    let (base_url, _) = spawn_mock_server(move |_req| {
        let mut guard = idx_clone.lock().expect("lock idx");
        let (status, reason, body) = &cases_clone[*guard];
        *guard += 1;
        MockHttpResponse::json(*status, reason, body.clone())
    })
    .await;

    let http = reqwest::Client::new();

    let e401 = request_pickup(&http, &base_url, "tok", "ZT111111", "k1")
        .await
        .unwrap_err();
    assert!(matches!(e401, PickupError::Unauthorized));

    let e403_not_approved = request_pickup(&http, &base_url, "tok", "ZT111111", "k1")
        .await
        .unwrap_err();
    assert!(matches!(
        e403_not_approved,
        PickupError::Forbidden { ref error_code, .. } if error_code == "not_approved"
    ));

    let e403_wrong_id = request_pickup(&http, &base_url, "tok", "ZT111111", "k1")
        .await
        .unwrap_err();
    assert!(matches!(
        e403_wrong_id,
        PickupError::Forbidden { ref error_code, .. } if error_code == "wrong_identity"
    ));

    let e404 = request_pickup(&http, &base_url, "tok", "ZT111111", "k1")
        .await
        .unwrap_err();
    assert!(matches!(e404, PickupError::UnknownCode));

    let e410 = request_pickup(&http, &base_url, "tok", "ZT111111", "k1")
        .await
        .unwrap_err();
    assert!(matches!(
        e410,
        PickupError::SessionGone { ref error_code, .. } if error_code == "session_gone"
    ));

    let e429 = request_pickup(&http, &base_url, "tok", "ZT111111", "k1")
        .await
        .unwrap_err();
    assert!(matches!(e429, PickupError::RateLimited));

    let e502 = request_pickup(&http, &base_url, "tok", "ZT111111", "k1")
        .await
        .unwrap_err();
    assert!(matches!(e502, PickupError::HttpStatus(502, _)));
}

#[test]
fn tampered_ciphertext_wipes_k_doc_ciphertext_and_keypair() {
    let tv = kwrap_vector();
    let d1 = day1_vector();
    let mut kp = KioskKeypair::from_secret_bytes(&arr::<32>(&tv.kiosk_sk_hex));

    let mut tampered = Zeroizing::new(hex::decode(&d1.envelope_hex).expect("envelope hex"));
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01; // Corrupt GCM tag.

    let err = unwrap_and_decrypt_in_ram(&mut kp, &tv.wrapped_key_b64, &tv.session_id, &mut tampered)
        .unwrap_err();
    assert!(matches!(err, PickupError::Crypto(_)));

    // Ciphertext buffer must be zeroed.
    assert!(tampered.iter().all(|&b| b == 0x00));

    // Keypair must be wiped on decrypt failure too.
    assert_eq!(
        kp.unwrap_k_doc_b64(&tv.wrapped_key_b64, &tv.session_id)
            .unwrap_err(),
        KwrapError::KeyWiped
    );
}

#[test]
fn unwrap_failure_wipes_ciphertext_and_keypair() {
    let tv = kwrap_vector();
    let d1 = day1_vector();
    let mut kp = KioskKeypair::from_secret_bytes(&arr::<32>(&tv.kiosk_sk_hex));
    let mut ciphertext = Zeroizing::new(hex::decode(&d1.envelope_hex).expect("envelope hex"));

    let err = unwrap_and_decrypt_in_ram(
        &mut kp,
        &tv.wrapped_key_b64,
        "wrong-session-id",
        &mut ciphertext,
    )
    .unwrap_err();
    assert!(matches!(err, PickupError::Kwrap(KwrapError::UnwrapFailed)));
    assert!(ciphertext.iter().all(|&b| b == 0x00));
    assert_eq!(
        kp.unwrap_k_doc_b64(&tv.wrapped_key_b64, &tv.session_id)
            .unwrap_err(),
        KwrapError::KeyWiped
    );
}

#[tokio::test]
async fn download_enforces_max_bytes_and_min_envelope_len() {
    let (base_url, _) = spawn_mock_server(|req| match req.path.as_str() {
        "/too-large-cl" => MockHttpResponse::binary(200, "OK", vec![0xAB; 200]),
        "/too-large-chunked" => {
            MockHttpResponse::chunked_binary(200, "OK", vec![vec![0xCD; 60], vec![0xEF; 60]])
        }
        "/too-short" => MockHttpResponse::binary(200, "OK", vec![0x11; MIN_ENVELOPE_LEN - 1]),
        "/s3-denied" => MockHttpResponse::binary(403, "Forbidden", b"<Error>AccessDenied</Error>".to_vec()),
        _ => MockHttpResponse::binary(404, "Not Found", Vec::new()),
    })
    .await;

    let http = reqwest::Client::new();

    // Content-Length > max_bytes rejected before reading.
    let err_cl = download_ephemeral_ciphertext(&http, &format!("{base_url}/too-large-cl"), 100)
        .await
        .unwrap_err();
    assert!(matches!(
        err_cl,
        PickupError::DownloadTooLarge {
            max_bytes: 100,
            actual_bytes: 200
        }
    ));

    // Streaming chunks exceeding max_bytes aborted immediately.
    let err_chunked =
        download_ephemeral_ciphertext(&http, &format!("{base_url}/too-large-chunked"), 100)
            .await
            .unwrap_err();
    assert!(matches!(
        err_chunked,
        PickupError::DownloadTooLarge {
            max_bytes: 100,
            actual_bytes: 120
        }
    ));

    // Below 28-byte MIN_ENVELOPE_LEN rejected.
    let err_short = download_ephemeral_ciphertext(&http, &format!("{base_url}/too-short"), 1024)
        .await
        .unwrap_err();
    assert!(matches!(
        err_short,
        PickupError::DownloadTooShort {
            min_bytes: MIN_ENVELOPE_LEN,
            actual_bytes
        } if actual_bytes == MIN_ENVELOPE_LEN - 1
    ));

    // Non-2xx from S3 presigned URL surfaces HttpStatus.
    let err_http = download_ephemeral_ciphertext(&http, &format!("{base_url}/s3-denied"), 1024)
        .await
        .unwrap_err();
    assert!(matches!(err_http, PickupError::HttpStatus(403, _)));
}

#[test]
fn post_wipe_hex_sample_is_capped_at_256_bytes_while_checking_all_bytes() {
    let mut kp = KioskKeypair::generate().expect("keygen");
    let k_doc = [0x42u8; 32];
    let session_id = "sess-large-sample";
    let wrapped_b64 = B64.encode(wrap_k_doc(&kp.public_key(), &k_doc, session_id).expect("wrap"));

    let plaintext = vec![0x5Au8; 400];
    let nonce = [0x11u8; 12];
    let mut ct = plaintext.clone();
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&k_doc));
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), b"", &mut ct)
        .expect("encrypt");

    let mut envelope = Vec::with_capacity(12 + ct.len() + 16);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ct);
    envelope.extend_from_slice(tag.as_slice());

    let mut ct_buf = Zeroizing::new(envelope);
    let mut job =
        unwrap_and_decrypt_in_ram(&mut kp, &wrapped_b64, session_id, &mut ct_buf).expect("decrypt");
    assert_eq!(job.byte_len(), 400);

    let telemetry = job.wipe_and_build_telemetry(&mut kp, session_id, "kiosk-sample");
    assert_eq!(telemetry.wiped_bytes, 400);
    assert_eq!(telemetry.post_wipe_hex_sample.len(), 256);
    assert!(telemetry.post_wipe_hex_sample.iter().all(|&b| b == 0x00));
    assert_eq!(telemetry.non_zero_remaining, 0);
    assert!(telemetry.verified_zero);
}
