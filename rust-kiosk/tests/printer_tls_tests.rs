//! Encrypted printer link tests:
//! - Cross-platform TOFU SHA-256 certificate pinning and no-downgrade checks (Linux + Windows).
//! - Windows SChannel client against a loopback TLS 1.2 mock printer (`#[cfg(windows)]`).
//!
//! The real HP Ink Tank Wireless 410 printed over TLS but never sent the `Print-Job` reply.
//! These tests check that the kiosk then finishes as "sent, not confirmed" instead of failing,
//! and that a reply arriving after the kiosk half-closes can still be read through TLS.
//! The mock's certificate is generated in memory for each run (nothing on disk).

use sha2::{Digest, Sha256};

use zerotrace_core::ipp::{
    cert_sha256_hex, determine_printer_tls_mode, normalize_cert_fingerprint,
    print_locked_buffer_with_plan_and_timeouts, verify_cert_pin, IppError, PrintOptions,
    PrintPlan, PrintTimeouts, PrinterTlsMode,
};
use zerotrace_core::LockedBuffer;

#[test]
fn verify_cert_pin_matches_normalizes_and_rejects_mismatch() {
    let fake_der = b"DER-encoded-mock-printer-leaf-cert-v1";
    let expected_hex = hex::encode(Sha256::digest(fake_der));
    assert_eq!(cert_sha256_hex(fake_der), expected_hex);

    // Unpinned first-use returns IppsUnpinned + computed lowercase hex fingerprint.
    let (mode, fp) = verify_cert_pin(fake_der, None).expect("unpinned allowed");
    assert_eq!(mode, PrinterTlsMode::IppsUnpinned);
    assert_eq!(fp, expected_hex);

    let (mode_blank, fp_blank) = verify_cert_pin(fake_der, Some("   ")).expect("blank pin unpinned");
    assert_eq!(mode_blank, PrinterTlsMode::IppsUnpinned);
    assert_eq!(fp_blank, expected_hex);

    // Exact match returns IppsPinned.
    let (mode_pinned, fp_pinned) =
        verify_cert_pin(fake_der, Some(&expected_hex)).expect("exact pin matches");
    assert_eq!(mode_pinned, PrinterTlsMode::IppsPinned);
    assert_eq!(fp_pinned, expected_hex);

    // Uppercase + colon + whitespace formatting is normalized before comparing.
    let formatted_pin = expected_hex
        .to_ascii_uppercase()
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(":");
    let formatted_with_ws = format!("  {formatted_pin}\n");
    assert_eq!(normalize_cert_fingerprint(&formatted_with_ws), expected_hex);
    let (mode_norm, _) =
        verify_cert_pin(fake_der, Some(&formatted_with_ws)).expect("normalized pin matches");
    assert_eq!(mode_norm, PrinterTlsMode::IppsPinned);

    // Mismatched certificate hard-fails (CertPinMismatch).
    let wrong_der = b"DER-encoded-attacker-cert-v2";
    let wrong_hex = cert_sha256_hex(wrong_der);
    let err = verify_cert_pin(wrong_der, Some(&expected_hex)).expect_err("mismatch must fail");
    match err {
        IppError::CertPinMismatch { expected, actual } => {
            assert_eq!(expected, expected_hex);
            assert_eq!(actual, wrong_hex);
        }
        other => panic!("expected CertPinMismatch, got {other:?}"),
    }

    // Malformed pin string fails closed.
    assert!(matches!(
        verify_cert_pin(fake_der, Some("not-a-valid-sha256")),
        Err(IppError::CertPinMismatch { .. })
    ));
}

#[test]
fn printer_tls_mode_wire_strings_and_uri_classification() {
    assert_eq!(PrinterTlsMode::IppsPinned.as_wire_str(), "ipps_pinned");
    assert_eq!(PrinterTlsMode::IppsUnpinned.as_wire_str(), "ipps_unpinned");
    assert_eq!(PrinterTlsMode::IppPlaintext.as_wire_str(), "ipp_plaintext");

    assert_eq!(
        determine_printer_tls_mode("ipps://192.168.1.50/ipp/print", Some("abcd")),
        PrinterTlsMode::IppsPinned
    );
    assert_eq!(
        determine_printer_tls_mode("ipps://192.168.1.50/ipp/print", None),
        PrinterTlsMode::IppsUnpinned
    );
    assert_eq!(
        determine_printer_tls_mode("ipps://192.168.1.50/ipp/print", Some("  ")),
        PrinterTlsMode::IppsUnpinned
    );
    assert_eq!(
        determine_printer_tls_mode("ipp://192.168.1.50/ipp/print", Some("abcd")),
        PrinterTlsMode::IppPlaintext
    );
}

#[tokio::test]
async fn explicit_ipps_does_not_downgrade_to_plaintext_ipp_listener() {
    // Bind a plain TCP/HTTP listener on loopback: if ipps:// silently downgraded to ipp://,
    // this listener would receive the plaintext document bytes.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let doc_bytes = b"%PDF-1.4\nSECRET-NEVER-DOWNGRADE\n%%EOF\n";

    let server = tokio::spawn(async move {
        let accepted = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            listener.accept(),
        )
        .await;
        if let Ok(Ok((mut sock, _))) = accepted {
            use tokio::io::AsyncReadExt;
            let mut buf = Vec::new();
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                sock.read_to_end(&mut buf),
            )
            .await;
            buf
        } else {
            Vec::new()
        }
    });

    let doc = LockedBuffer::from_slice_best_effort(doc_bytes);
    let http = reqwest::Client::new();
    let err = print_locked_buffer_with_plan_and_timeouts(
        &http,
        &format!("ipps://127.0.0.1:{port}/ipp/print"),
        &doc,
        true,
        PrintOptions::default(),
        &PrintPlan::default(),
        PrintTimeouts {
            total: std::time::Duration::from_secs(5),
            reply_wait: std::time::Duration::from_millis(200),
            reply_wait_after_close: std::time::Duration::from_millis(200),
        },
    )
    .await
    .expect_err("explicit ipps:// must fail rather than downgrade to plaintext ipp://");

    let received = server.await.expect("server task");
    assert!(
        !received.windows(b"SECRET-NEVER-DOWNGRADE".len()).any(|w| w == b"SECRET-NEVER-DOWNGRADE"),
        "plaintext document must never be sent over a downgraded connection"
    );
    assert!(
        !received.starts_with(b"POST "),
        "must never send plaintext HTTP POST when ipps:// fails"
    );
    assert!(
        err.to_string().to_ascii_lowercase().contains("tls")
            || err.to_string().to_ascii_lowercase().contains("ipps"),
        "error should clearly indicate TLS/ipps failure, got: {err}"
    );
}

#[cfg(windows)]
mod windows_tls_tests {
    use super::*;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

/// Minimal self-signed X.509 v3 certificate with a fresh P-256 key (like a printer's).
fn self_signed_p256() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("key");
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .expect("parse key");

    let sig_alg = seq(&[der(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    let cn = seq(&[
        der(0x06, &[0x55, 0x04, 0x03]),
        der(0x0C, b"zt-test-printer"),
    ]);
    let name = seq(&[der(0x31, &cn)]);
    let validity = seq(&[der(0x17, b"250101000000Z"), der(0x17, b"491231235959Z")]);
    let spki = seq(&[
        seq(&[
            der(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            der(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]),
        der(0x03, &[&[0u8][..], kp.public_key().as_ref()].concat()),
    ]);
    let tbs = seq(&[
        der(0xA0, &der(0x02, &[2])),
        der(0x02, &[1]),
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
    ]);
    let sig = kp.sign(&rng, &tbs).expect("sign");
    let cert = seq(&[
        tbs,
        sig_alg,
        der(0x03, &[&[0u8][..], sig.as_ref()].concat()),
    ]);
    (
        CertificateDer::from(cert),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())),
    )
}

#[derive(Clone, Copy)]
enum Mode {
    /// Replies normally once the whole request has arrived.
    Reply,
    /// Never replies; keeps the connection open (the HP Ink Tank 410's behaviour).
    NeverReply,
    /// Replies only after the kiosk half-closes its side.
    ReplyAfterEof,
}

fn ipp_ok_response(job_id: i32) -> Vec<u8> {
    let mut ipp = vec![0x02, 0x00, 0x00, 0x00, 0, 0, 0, 2, 0x01];
    for (tag, name, value) in [
        (0x47u8, "attributes-charset", &b"utf-8"[..]),
        (0x48, "attributes-natural-language", b"en"),
    ] {
        ipp.push(tag);
        ipp.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ipp.extend_from_slice(name.as_bytes());
        ipp.extend_from_slice(&(value.len() as u16).to_be_bytes());
        ipp.extend_from_slice(value);
    }
    ipp.push(0x02);
    ipp.push(0x21);
    ipp.extend_from_slice(&6u16.to_be_bytes());
    ipp.extend_from_slice(b"job-id");
    ipp.extend_from_slice(&4u16.to_be_bytes());
    ipp.extend_from_slice(&job_id.to_be_bytes());
    ipp.push(0x03);
    let mut resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n",
        ipp.len()
    )
    .into_bytes();
    resp.extend_from_slice(&ipp);
    resp
}

/// Reads one HTTP request (Title-Case `Content-Length`) and returns its body length.
async fn read_request<S: AsyncRead + Unpin>(sock: &mut S) -> usize {
    let mut raw = Vec::new();
    let mut buf = [0u8; 65536];
    let (header_end, len) = loop {
        let n = sock.read(&mut buf).await.expect("read");
        assert!(n > 0, "EOF before headers");
        raw.extend_from_slice(&buf[..n]);
        if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&raw[..p]).to_string();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length:"))
                .and_then(|v| v.trim().parse().ok())
                .expect("Title-Case Content-Length");
            break (p + 4, len);
        }
    };
    while raw.len() < header_end + len {
        let n = sock.read(&mut buf).await.expect("read body");
        assert!(n > 0, "EOF in body");
        raw.extend_from_slice(&buf[..n]);
    }
    len
}

/// TLS 1.2 mock printer. Returns (port, certificate SHA-256 hex, handle -> body bytes received).
async fn spawn_tls_printer(mode: Mode) -> (u16, String, tokio::task::JoinHandle<usize>) {
    let (cert, key) = self_signed_p256();
    let cert_sha256 = hex::encode(Sha256::digest(cert.as_ref()));
    // `ring` provider: deprecated only for lacking post-quantum key exchange, which a TLS 1.2
    // mock printer does not need (and it avoids building aws-lc).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("tls12")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("cert");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(tcp).await.expect("TLS handshake");
        let body_len = read_request(&mut tls).await;
        match mode {
            Mode::Reply => {
                tls.write_all(&ipp_ok_response(9)).await.expect("write");
                let _ = tls.shutdown().await;
            }
            Mode::NeverReply => {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Mode::ReplyAfterEof => {
                // Wait for the kiosk's half-close: TCP EOF (an error to rustls, as no
                // close_notify came with it).
                let mut buf = [0u8; 1024];
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                tls.write_all(&ipp_ok_response(5))
                    .await
                    .expect("write after EOF");
                tls.flush().await.expect("flush");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        body_len
    });
    (port, cert_sha256, handle)
}

fn short_timeouts() -> PrintTimeouts {
    PrintTimeouts {
        total: Duration::from_secs(10),
        reply_wait: Duration::from_millis(400),
        reply_wait_after_close: Duration::from_millis(400),
    }
}

async fn print_to(
    port: u16,
) -> Result<zerotrace_core::ipp::PrintJobResult, zerotrace_core::ipp::IppError> {
    let doc = LockedBuffer::from_slice_best_effort(b"%PDF-1.4\n%%EOF\n");
    let http = reqwest::Client::new();
    print_locked_buffer_with_plan_and_timeouts(
        &http,
        &format!("ipps://127.0.0.1:{port}/ipp/print"),
        &doc,
        true,
        PrintOptions::default(),
        &PrintPlan::default(),
        short_timeouts(),
    )
    .await
}

#[tokio::test]
async fn tls_printer_reply_is_confirmed_and_encrypted() {
    let (port, cert_sha256, handle) = spawn_tls_printer(Mode::Reply).await;
    let res = print_to(port).await.expect("print over TLS");
    let body_len = handle.await.expect("server");
    assert!(res.encrypted);
    assert!(res.printer_confirmed);
    assert_eq!(res.job_id, Some(9));
    assert_eq!(
        res.printer_cert_sha256.as_deref(),
        Some(cert_sha256.as_str())
    );
    assert_eq!(res.bytes_sent, body_len);
}

#[tokio::test]
async fn tls_printer_that_never_replies_finishes_as_sent_unconfirmed() {
    // Regression: half-closing with TLS close_notify made every later read return EOF at
    // once, so this ended in an "unexpected EOF" print error instead of "sent".
    let (port, _, handle) = spawn_tls_printer(Mode::NeverReply).await;
    let started = Instant::now();
    let res = print_to(port)
        .await
        .expect("no reply is not an error once the whole document was sent");
    assert!(started.elapsed() < Duration::from_secs(5), "does not hang");
    assert!(res.encrypted);
    assert!(!res.printer_confirmed);
    assert_eq!(res.job_id, None);
    let body_len = handle.await.expect("server");
    assert_eq!(res.bytes_sent, body_len, "whole job reached the printer");
}

#[tokio::test]
async fn tls_reply_after_half_close_is_still_read() {
    // The half-close must leave the TLS session readable (TCP FIN, not close_notify).
    let (port, _, handle) = spawn_tls_printer(Mode::ReplyAfterEof).await;
    let res = print_to(port).await.expect("print");
    handle.await.expect("server");
    assert!(res.encrypted);
    assert!(res.printer_confirmed, "late reply through TLS is accepted");
    assert_eq!(res.job_id, Some(5));
}

#[tokio::test]
async fn tls_printer_pin_match_and_mismatch() {
    let (port, cert_sha256, handle) = spawn_tls_printer(Mode::Reply).await;
    let doc = LockedBuffer::from_slice_best_effort(b"%PDF-1.4\n%%EOF\n");
    let http = reqwest::Client::new();

    // Matching pin succeeds with IppsPinned.
    let pinned_plan = PrintPlan {
        pinned_cert_sha256: Some(cert_sha256.clone()),
        ..PrintPlan::default()
    };
    let res = print_locked_buffer_with_plan_and_timeouts(
        &http,
        &format!("ipps://127.0.0.1:{port}/ipp/print"),
        &doc,
        true,
        PrintOptions::default(),
        &pinned_plan,
        short_timeouts(),
    )
    .await
    .expect("matching pin succeeds");
    handle.await.expect("server");
    assert_eq!(res.tls_mode, PrinterTlsMode::IppsPinned);
    assert_eq!(res.printer_cert_sha256.as_deref(), Some(cert_sha256.as_str()));

    // Mismatched pin hard-fails before sending the document.
    let (port2, _, _handle2) = spawn_tls_printer(Mode::Reply).await;
    let wrong_plan = PrintPlan {
        pinned_cert_sha256: Some("0".repeat(64)),
        ..PrintPlan::default()
    };
    let err = print_locked_buffer_with_plan_and_timeouts(
        &http,
        &format!("ipps://127.0.0.1:{port2}/ipp/print"),
        &doc,
        true,
        PrintOptions::default(),
        &wrong_plan,
        short_timeouts(),
    )
    .await
    .expect_err("mismatched pin must fail");
    assert!(matches!(err, IppError::CertPinMismatch { .. }));
}
}
