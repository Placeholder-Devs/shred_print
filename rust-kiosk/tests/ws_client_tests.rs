use std::collections::HashMap;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;
use url::Url;
use zeroize::Zeroizing;

use zerotrace_core::ipp::PrinterTlsMode;
use zerotrace_core::types::{PrinterClass, PrinterInfo, WipeTelemetry};
use zerotrace_core::ws_client::{build_kiosk_ws_url, KioskWsClient, RelayedKey, WsError};

async fn spawn_mock_ws<F, Fut>(handler: F) -> (String, oneshot::Receiver<String>)
where
    F: FnOnce(tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock ws");
    let addr = listener.local_addr().expect("local_addr");
    let (uri_tx, uri_rx) = oneshot::channel::<String>();

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept tcp");
        let mut captured_uri = String::new();
        let ws = accept_hdr_async(stream, |req: &Request, resp: Response| {
            captured_uri = req.uri().to_string();
            Ok(resp)
        })
        .await
        .expect("ws handshake");
        let _ = uri_tx.send(captured_uri);
        handler(ws).await;
    });

    (format!("ws://{addr}/prod"), uri_rx)
}

fn sample_printer(name: &str) -> PrinterInfo {
    PrinterInfo {
        name: name.to_string(),
        class: PrinterClass::DirectRamOnlyIpp,
        uri: "ipp://192.168.1.50:631/ipp/print".to_string(),
        make_and_model: Some("HP LaserJet".to_string()),
        supported_formats: vec!["application/pdf".to_string()],
    }
}

fn sample_telemetry() -> WipeTelemetry {
    WipeTelemetry {
        session_id: "sess-123".to_string(),
        kiosk_id: "kiosk-sub-01".to_string(),
        wiped_bytes: 4096,
        verified_zero: true,
        key_pinned: true,
        buffer_pinned: false,
        sha256_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        buffer_addr_hex: "0x7fff00001000".to_string(),
        non_zero_remaining: 0,
        post_wipe_hex_sample: vec![0; 16],
    }
}

#[test]
fn build_url_appends_role_and_token_preserving_existing_params() {
    let built = build_kiosk_ws_url("wss://example.com/prod?stage=1", "tok-abc-123")
        .expect("valid ws url");
    let parsed = Url::parse(&built).expect("parse built url");
    let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();

    assert_eq!(params.get("stage").map(String::as_str), Some("1"));
    assert_eq!(params.get("role").map(String::as_str), Some("kiosk"));
    assert_eq!(params.get("token").map(String::as_str), Some("tok-abc-123"));
}

#[test]
fn build_url_rejects_empty_token_and_never_leaks_token_in_errors() {
    assert!(matches!(
        build_kiosk_ws_url("wss://example.com/prod", "   "),
        Err(WsError::EmptyAccessToken)
    ));

    let secret = "super-secret-access-token-999";
    let err = build_kiosk_ws_url("https://example.com/prod", secret).unwrap_err();
    let display = err.to_string();
    let debug = format!("{err:?}");
    assert!(!display.contains(secret), "Display leaked secret");
    assert!(!debug.contains(secret), "Debug leaked secret");
}

#[tokio::test]
async fn connection_failure_redacts_token_from_error_output() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let secret = "eyJ_secret_cognito_access_token_xyz";
    let err = KioskWsClient::connect(&format!("ws://{addr}/prod"), secret)
        .await
        .unwrap_err();
    let display = err.to_string();
    let debug = format!("{err:?}");
    assert!(!display.contains(secret), "Display leaked token: {display}");
    assert!(!debug.contains(secret), "Debug leaked token: {debug}");
}

#[test]
fn relayed_key_debug_redacts_wrapped_key_b64() {
    let secret_blob = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let relayed = RelayedKey {
        session_id: "sess-abc".to_string(),
        wrapped_key_b64: Zeroizing::new(secret_blob.to_string()),
    };
    let dbg = format!("{relayed:?}");
    assert!(dbg.contains("sess-abc"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(secret_blob));
}

#[tokio::test]
async fn full_kiosk_ws_flow_wire_parity_and_ping_pong() {
    let pk_b64 = B64_STANDARD.encode([0x42u8; 32]);
    let wrapped_blob_b64 = B64_STANDARD.encode([0x01u8; 93]);
    let pk_expected = pk_b64.clone();
    let wrapped_expected = wrapped_blob_b64.clone();

    let (ws_url, uri_rx) = spawn_mock_ws(move |mut ws| async move {
        // 1. Expect pair frame
        let pair_txt = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t,
            other => panic!("expected text pair frame, got {other:?}"),
        };
        let pair_json: Value = serde_json::from_str(&pair_txt).unwrap();
        assert_eq!(pair_json["action"], "pair");
        assert_eq!(pair_json["code"], "ZT9K2M4P");
        assert_eq!(pair_json["kiosk_id"], "kiosk-sub-01");

        ws.send(Message::Text(
            serde_json::json!({
                "event": "session.paired",
                "session_id": "sess-123",
                "kiosk_id": "kiosk-sub-01"
            })
            .to_string(),
        ))
        .await
        .unwrap();

        // 2. Expect kiosk-pubkey frame
        let pubkey_txt = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t,
            other => panic!("expected text kiosk-pubkey frame, got {other:?}"),
        };
        let pubkey_json: Value = serde_json::from_str(&pubkey_txt).unwrap();
        assert_eq!(pubkey_json["action"], "kiosk-pubkey");
        assert_eq!(pubkey_json["pk_kiosk_b64"], pk_expected);
        assert_eq!(pubkey_json["printer_class"], "Direct RAM-Only IPP");
        let sent_name = pubkey_json["printer_name"].as_str().unwrap();
        assert!(!sent_name.chars().any(|c| c.is_control()));
        assert_eq!(sent_name.chars().count(), 128);

        // 3. Send Ping -> assert Pong, then session.approved, then key.relayed
        ws.send(Message::Ping(vec![1, 2, 3, 4])).await.unwrap();
        let pong = ws.next().await.unwrap().unwrap();
        assert_eq!(pong, Message::Pong(vec![1, 2, 3, 4]));

        ws.send(Message::Text(
            serde_json::json!({
                "event": "session.approved",
                "session_id": "sess-123"
            })
            .to_string(),
        ))
        .await
        .unwrap();

        ws.send(Message::Text(
            serde_json::json!({
                "event": "key.relayed",
                "session_id": "sess-123",
                "wrapped_key_b64": wrapped_expected
            })
            .to_string(),
        ))
        .await
        .unwrap();

        // 4. Expect wipe-attestation frame
        let wipe_txt = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t,
            other => panic!("expected text wipe-attestation frame, got {other:?}"),
        };
        let wipe_json: Value = serde_json::from_str(&wipe_txt).unwrap();
        assert_eq!(wipe_json["action"], "wipe-attestation");
        assert_eq!(wipe_json["wiped_bytes"], 4096);
        assert_eq!(wipe_json["verified_zero"], true);
        assert_eq!(wipe_json["key_pinned"], true);
        assert_eq!(wipe_json["buffer_pinned"], false);
        assert_eq!(
            wipe_json["sha256_hex"],
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        // Ensure exact field set (no extra fields beyond spec)
        assert_eq!(wipe_json.as_object().unwrap().len(), 6);

        // 5. Expect clean close
        while let Some(msg) = ws.next().await {
            if matches!(msg, Ok(Message::Close(_))) {
                break;
            }
        }
    })
    .await;

    let mut client = KioskWsClient::connect(&ws_url, "access-tok-xyz")
        .await
        .expect("connect");

    // Verify query params received by server
    let req_uri = uri_rx.await.expect("captured uri");
    let full = Url::parse(&format!("ws://localhost{req_uri}")).unwrap();
    let params: HashMap<String, String> = full.query_pairs().into_owned().collect();
    assert_eq!(params.get("role").map(String::as_str), Some("kiosk"));
    assert_eq!(
        params.get("token").map(String::as_str),
        Some("access-tok-xyz")
    );

    let paired = client
        .pair("  zt9k2m4p ", "kiosk-sub-01")
        .await
        .expect("pair");
    assert_eq!(paired.session_id, "sess-123");
    assert_eq!(paired.kiosk_id, "kiosk-sub-01");

    let long_dirty_name = format!("HP\n\x07 {}", "A".repeat(150));
    client
        .send_kiosk_pubkey(&pk_b64, &sample_printer(&long_dirty_name))
        .await
        .expect("send_kiosk_pubkey");

    let mut statuses = Vec::new();
    let relayed = client
        .wait_for_key_relay("sess-123", Duration::from_secs(2), |s| {
            statuses.push(s.to_string())
        })
        .await
        .expect("wait_for_key_relay");
    assert_eq!(statuses, vec!["session.approved".to_string()]);
    assert_eq!(relayed.session_id, "sess-123");
    assert_eq!(relayed.wrapped_key_b64.as_str(), wrapped_blob_b64);

    client
        .send_wipe_attestation(&sample_telemetry())
        .await
        .expect("send_wipe_attestation");

    client.close().await.expect("close");
}

#[tokio::test]
async fn pair_maps_backend_errors_and_validates_inputs() {
    for (wire_err, check) in [
        ("already_paired", Box::new(|e: &WsError| matches!(e, WsError::AlreadyPaired)) as Box<dyn Fn(&WsError) -> bool>),
        ("unknown_code", Box::new(|e: &WsError| matches!(e, WsError::UnknownCode))),
        ("session_gone", Box::new(|e: &WsError| matches!(e, WsError::SessionGone))),
        ("wrong_identity", Box::new(|e: &WsError| matches!(e, WsError::WrongIdentity))),
        ("kiosk_role_required", Box::new(|e: &WsError| matches!(e, WsError::ServerError(c) if c == "kiosk_role_required"))),
    ] {
        let wire_err_owned = wire_err.to_string();
        let (ws_url, _) = spawn_mock_ws(move |mut ws| async move {
            let _ = ws.next().await;
            ws.send(Message::Text(
                serde_json::json!({ "error": wire_err_owned }).to_string(),
            ))
            .await
            .unwrap();
        })
        .await;

        let mut client = KioskWsClient::connect(&ws_url, "tok-1").await.unwrap();
        let err = client.pair("ZT9K2M4P", "kiosk-01").await.unwrap_err();
        assert!(check(&err), "unexpected error for {wire_err}: {err:?}");
    }

    // Input validation without even needing server messages
    let (ws_url, _) = spawn_mock_ws(|mut ws| async move {
        let _ = ws.next().await;
    })
    .await;
    let mut client = KioskWsClient::connect(&ws_url, "tok-1").await.unwrap();
    assert!(matches!(
        client.pair("   ", "kiosk-01").await,
        Err(WsError::EmptyCode)
    ));
    assert!(matches!(
        client.pair("ZT9K2M4P", "  ").await,
        Err(WsError::EmptyKioskId)
    ));
    assert!(matches!(
        client
            .send_kiosk_pubkey("not-valid-base64!!!", &sample_printer("HP"))
            .await,
        Err(WsError::InvalidPublicKey(_))
    ));
    let short_pk = B64_STANDARD.encode([0u8; 31]);
    assert!(matches!(
        client
            .send_kiosk_pubkey(&short_pk, &sample_printer("HP"))
            .await,
        Err(WsError::InvalidPublicKey(_))
    ));
}

#[tokio::test]
async fn wait_for_key_relay_rejects_wrong_session_id() {
    let wrapped_blob_b64 = B64_STANDARD.encode([0x01u8; 93]);
    let (ws_url, _) = spawn_mock_ws(move |mut ws| async move {
        ws.send(Message::Text(
            serde_json::json!({
                "event": "key.relayed",
                "session_id": "sess-other",
                "wrapped_key_b64": wrapped_blob_b64
            })
            .to_string(),
        ))
        .await
        .unwrap();
    })
    .await;

    let mut client = KioskWsClient::connect(&ws_url, "tok-1").await.unwrap();
    let err = client
        .wait_for_key_relay("sess-expected", Duration::from_secs(1), |_| {})
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        WsError::SessionMismatch { expected, actual }
        if expected == "sess-expected" && actual == "sess-other"
    ));
}

#[tokio::test]
async fn wait_for_key_relay_handles_denied_gone_and_timeout() {
    // 1. session.denied
    let (ws_url, _) = spawn_mock_ws(|mut ws| async move {
        ws.send(Message::Text(
            serde_json::json!({ "event": "session.denied" }).to_string(),
        ))
        .await
        .unwrap();
    })
    .await;
    let mut client = KioskWsClient::connect(&ws_url, "tok-1").await.unwrap();
    assert!(matches!(
        client
            .wait_for_key_relay("sess-1", Duration::from_secs(1), |_| {})
            .await,
        Err(WsError::Denied)
    ));

    // 2. status == "DENIED"
    let (ws_url, _) = spawn_mock_ws(|mut ws| async move {
        ws.send(Message::Text(
            serde_json::json!({ "status": "DENIED" }).to_string(),
        ))
        .await
        .unwrap();
    })
    .await;
    let mut client = KioskWsClient::connect(&ws_url, "tok-1").await.unwrap();
    assert!(matches!(
        client
            .wait_for_key_relay("sess-1", Duration::from_secs(1), |_| {})
            .await,
        Err(WsError::Denied)
    ));

    // 3. error == "session_gone"
    let (ws_url, _) = spawn_mock_ws(|mut ws| async move {
        ws.send(Message::Text(
            serde_json::json!({ "error": "session_gone" }).to_string(),
        ))
        .await
        .unwrap();
    })
    .await;
    let mut client = KioskWsClient::connect(&ws_url, "tok-1").await.unwrap();
    assert!(matches!(
        client
            .wait_for_key_relay("sess-1", Duration::from_secs(1), |_| {})
            .await,
        Err(WsError::SessionGone)
    ));

    // 4. timeout
    let (ws_url, _) = spawn_mock_ws(|mut ws| async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let _ = ws.close(None).await;
    })
    .await;
    let mut client = KioskWsClient::connect(&ws_url, "tok-1").await.unwrap();
    assert!(matches!(
        client
            .wait_for_key_relay("sess-1", Duration::from_millis(60), |_| {})
            .await,
        Err(WsError::TimedOut)
    ));
}

#[tokio::test]
async fn send_wipe_attestation_surfaces_immediate_server_error() {
    let (ws_url, _) = spawn_mock_ws(|mut ws| async move {
        let _ = ws.next().await;
        ws.send(Message::Text(
            serde_json::json!({ "error": "session_not_printable" }).to_string(),
        ))
        .await
        .unwrap();
    })
    .await;

    let mut client = KioskWsClient::connect(&ws_url, "tok-1").await.unwrap();
    let err = client
        .send_wipe_attestation(&sample_telemetry())
        .await
        .unwrap_err();
    assert!(matches!(err, WsError::ServerError(code) if code == "session_not_printable"));
}

#[tokio::test]
async fn send_kiosk_pubkey_with_tls_serializes_mode_and_omits_when_none() {
    let pk_b64 = B64_STANDARD.encode([0x11u8; 32]);
    let (ws_url, _) = spawn_mock_ws(move |mut ws| async move {
        let mut received = Vec::new();
        for _ in 0..4 {
            let txt = match ws.next().await.unwrap().unwrap() {
                Message::Text(t) => t,
                other => panic!("expected text frame, got {other:?}"),
            };
            received.push(serde_json::from_str::<Value>(&txt).unwrap());
        }
        assert_eq!(received[0]["printer_tls_mode"], "ipps_pinned");
        assert_eq!(received[1]["printer_tls_mode"], "ipps_unpinned");
        assert_eq!(received[2]["printer_tls_mode"], "ipp_plaintext");
        assert!(received[3].get("printer_tls_mode").is_none());
    })
    .await;

    let mut client = KioskWsClient::connect(&ws_url, "tok-1").await.unwrap();
    let printer = sample_printer("HP LaserJet");
    client
        .send_kiosk_pubkey_with_tls(&pk_b64, &printer, Some(PrinterTlsMode::IppsPinned))
        .await
        .unwrap();
    client
        .send_kiosk_pubkey_with_tls(&pk_b64, &printer, Some(PrinterTlsMode::IppsUnpinned))
        .await
        .unwrap();
    client
        .send_kiosk_pubkey_with_tls(&pk_b64, &printer, Some(PrinterTlsMode::IppPlaintext))
        .await
        .unwrap();
    client.send_kiosk_pubkey(&pk_b64, &printer).await.unwrap();
    client.close().await.unwrap();
}
