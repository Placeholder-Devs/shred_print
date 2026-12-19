//! Print plan (encrypted endpoint + in-RAM raster) and how `print_locked_buffer_with_plan`
//! follows it, against loopback mock IPP printers.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zerotrace_core::ipp::{
    extract_print_plan, parse_ipp_response, print_locked_buffer_with_plan,
    print_locked_buffer_with_plan_and_timeouts, PrintOptions, PrintPlan, PrintTimeouts, RasterCaps,
};
use zerotrace_core::raster::PageSize;
use zerotrace_core::LockedBuffer;

const TRANSPARENT_BLACK_SQUARE_PNG: &[u8] = include_bytes!("fixtures/transparent_black_square.png");

fn push_attr(buf: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    buf.push(tag);
    buf.extend_from_slice(&(name.len() as u16).to_be_bytes());
    buf.extend_from_slice(name.as_bytes());
    buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buf.extend_from_slice(value);
}

fn resolution(dpi: i32) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&dpi.to_be_bytes());
    v.extend_from_slice(&dpi.to_be_bytes());
    v.push(3); // dots per inch
    v
}

/// Get-Printer-Attributes reply shaped like the HP Ink Tank Wireless 410's.
fn hp_like_response(uris: &[&str], formats: &[&str]) -> Vec<u8> {
    let mut out = vec![0x02, 0x00, 0x00, 0x00, 0, 0, 0, 1, 0x01];
    push_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    push_attr(&mut out, 0x48, "attributes-natural-language", b"en");
    out.push(0x04);
    push_attr(&mut out, 0x42, "printer-name", b"HP834D44");
    for (i, uri) in uris.iter().enumerate() {
        push_attr(
            &mut out,
            0x45,
            if i == 0 { "printer-uri-supported" } else { "" },
            uri.as_bytes(),
        );
    }
    for (i, f) in formats.iter().enumerate() {
        push_attr(
            &mut out,
            0x49,
            if i == 0 {
                "document-format-supported"
            } else {
                ""
            },
            f.as_bytes(),
        );
    }
    push_attr(
        &mut out,
        0x32,
        "pwg-raster-document-resolution-supported",
        &resolution(600),
    );
    push_attr(&mut out, 0x32, "", &resolution(300));
    push_attr(
        &mut out,
        0x44,
        "pwg-raster-document-type-supported",
        b"sgray_8",
    );
    push_attr(&mut out, 0x44, "", b"srgb_8");
    push_attr(&mut out, 0x44, "media-default", b"iso_a4_210x297mm");
    out.push(0x03);
    out
}

#[test]
fn plan_uses_same_host_ipps_endpoint_and_raster() {
    let raw = hp_like_response(
        &[
            "ipp://192.168.0.6/ipp/print",
            "ipps://192.168.0.6:443/ipp/print",
        ],
        &["image/jpeg", "image/pwg-raster"],
    );
    let resp = parse_ipp_response(&raw).expect("parse");
    let plan = extract_print_plan(&resp, "ipp://192.168.0.6/ipp/print", false);
    assert_eq!(
        plan.secure_endpoint,
        Some((
            "https://192.168.0.6:443/ipp/print".to_string(),
            "ipps://192.168.0.6:443/ipp/print".to_string()
        ))
    );
    assert_eq!(
        plan.raster,
        Some(RasterCaps {
            dpi: 300,
            srgb_8: true,
            sgray_8: true,
            page: PageSize::A4
        }),
        "closest resolution to 300 dpi is chosen"
    );
}

#[test]
fn plan_ignores_ipps_endpoint_on_another_host() {
    // A printer must not be able to send the document to a different machine.
    let raw = hp_like_response(
        &["ipps://evil.example:443/ipp/print"],
        &["image/pwg-raster"],
    );
    let resp = parse_ipp_response(&raw).expect("parse");
    let plan = extract_print_plan(&resp, "ipp://192.168.0.6/ipp/print", false);
    assert_eq!(plan.secure_endpoint, None);
}

#[test]
fn plan_has_no_raster_without_pwg_support() {
    let raw = hp_like_response(
        &["ipp://192.168.0.6/ipp/print"],
        &["application/pdf", "image/jpeg"],
    );
    let resp = parse_ipp_response(&raw).expect("parse");
    let plan = extract_print_plan(&resp, "ipp://192.168.0.6/ipp/print", false);
    assert_eq!(plan.raster, None);
    assert_eq!(plan.secure_endpoint, None);
}

/// One-shot mock printer: reads one request, records the body, answers successful-ok with job-id 9.
async fn spawn_capturing_printer() -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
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
        let mut ipp = vec![0x02, 0x00, 0x00, 0x00, 0, 0, 0, 2, 0x01];
        push_attr(&mut ipp, 0x47, "attributes-charset", b"utf-8");
        push_attr(&mut ipp, 0x48, "attributes-natural-language", b"en");
        ipp.push(0x02);
        push_attr(&mut ipp, 0x21, "job-id", &9i32.to_be_bytes());
        ipp.push(0x03);
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n",
            ipp.len()
        )
        .into_bytes();
        resp.extend_from_slice(&ipp);
        sock.write_all(&resp).await.expect("write");
        let _ = sock.shutdown().await;
        raw[header_end..header_end + len].to_vec()
    });
    (port, handle)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("addr").port()
    // dropped here: nothing listens on this port any more
}

#[tokio::test]
async fn image_is_rendered_to_pwg_raster_when_printer_supports_it() {
    let (port, handle) = spawn_capturing_printer().await;
    let uri = format!("ipp://127.0.0.1:{port}/ipp/print");
    let plan = PrintPlan {
        secure_endpoint: None,
        raster: Some(RasterCaps {
            dpi: 72,
            srgb_8: true,
            sgray_8: true,
            page: PageSize::A4,
        }),
        ..PrintPlan::default()
    };
    let doc = LockedBuffer::from_slice_best_effort(TRANSPARENT_BLACK_SQUARE_PNG);
    let http = reqwest::Client::new();
    let res =
        print_locked_buffer_with_plan(&http, &uri, &doc, true, PrintOptions::default(), &plan)
            .await
            .expect("print");
    let body = handle.await.expect("server");

    assert!(res.rendered_raster);
    assert!(res.printer_confirmed, "mock printer replied");
    assert_eq!(res.document_format, "image/pwg-raster");
    assert_eq!(res.job_id, Some(9));
    assert_eq!(res.copies, 1);
    assert!(!res.encrypted);
    assert!(res.raster_pinned.is_some());
    assert!(
        contains(&body, b"image/pwg-raster"),
        "document-format attribute"
    );
    assert!(
        contains(&body, b"RaS2PwgRaster"),
        "PWG sync word + header follow the IPP header"
    );
    assert!(!contains(&body, b"\x89PNG"), "the original PNG is not sent");
    assert_eq!(res.bytes_sent, body.len());
}

#[tokio::test]
async fn non_image_document_is_sent_unchanged_even_with_raster_plan() {
    let (port, handle) = spawn_capturing_printer().await;
    let uri = format!("ipp://127.0.0.1:{port}/ipp/print");
    let plan = PrintPlan {
        secure_endpoint: None,
        raster: Some(RasterCaps {
            dpi: 72,
            srgb_8: true,
            sgray_8: false,
            page: PageSize::A4,
        }),
        ..PrintPlan::default()
    };
    let pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    let doc = LockedBuffer::from_slice_best_effort(pdf);
    let http = reqwest::Client::new();
    let res =
        print_locked_buffer_with_plan(&http, &uri, &doc, true, PrintOptions::default(), &plan)
            .await
            .expect("print");
    let body = handle.await.expect("server");
    assert!(!res.rendered_raster);
    assert_eq!(res.document_format, "application/pdf");
    assert!(body.ends_with(pdf));
}

#[tokio::test]
async fn advertised_tls_endpoint_that_cannot_connect_falls_back_to_plain() {
    let (port, handle) = spawn_capturing_printer().await;
    let uri = format!("ipp://127.0.0.1:{port}/ipp/print");
    let dead = closed_port();
    let plan = PrintPlan {
        secure_endpoint: Some((
            format!("https://127.0.0.1:{dead}/ipp/print"),
            format!("ipps://127.0.0.1:{dead}/ipp/print"),
        )),
        raster: None,
        ..PrintPlan::default()
    };
    let doc = LockedBuffer::from_slice_best_effort(b"%PDF-1.4\n%%EOF\n");
    let http = reqwest::Client::new();
    let res =
        print_locked_buffer_with_plan(&http, &uri, &doc, true, PrintOptions::default(), &plan)
            .await
            .expect("falls back to the configured plain URI");
    handle.await.expect("server");
    assert!(!res.encrypted, "fallback is reported honestly");
    assert_eq!(res.printer_cert_sha256, None);
}

#[tokio::test]
async fn explicit_ipps_uri_never_falls_back_to_plain() {
    let dead = closed_port();
    let uri = format!("ipps://127.0.0.1:{dead}/ipp/print");
    let doc = LockedBuffer::from_slice_best_effort(b"%PDF-1.4\n%%EOF\n");
    let http = reqwest::Client::new();
    let err = print_locked_buffer_with_plan(
        &http,
        &uri,
        &doc,
        true,
        PrintOptions::default(),
        &PrintPlan::default(),
    )
    .await
    .expect_err("no plain fallback for an explicit ipps:// printer");
    assert!(
        err.to_string().to_ascii_lowercase().contains("tls"),
        "got: {err}"
    );
}

#[derive(Clone, Copy)]
enum SilentMode {
    /// Never replies, keeps the connection open even after the kiosk half-closes.
    NeverReply,
    /// Replies only once the kiosk has half-closed its side (reads until EOF).
    ReplyAfterEof,
}

/// Mock printer that receives the whole job, then behaves per `mode`. Returns the number
/// of document bytes it received.
async fn spawn_silent_printer(mode: SilentMode) -> (u16, tokio::task::JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut raw = Vec::new();
        let mut buf = [0u8; 65536];
        // Read until the kiosk half-closes (EOF). The whole request arrives before that.
        loop {
            let n = sock.read(&mut buf).await.expect("read");
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        let received = raw.len();
        match mode {
            SilentMode::NeverReply => {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
            SilentMode::ReplyAfterEof => {
                let mut ipp = vec![0x02, 0x00, 0x00, 0x00, 0, 0, 0, 2, 0x01];
                push_attr(&mut ipp, 0x47, "attributes-charset", b"utf-8");
                push_attr(&mut ipp, 0x48, "attributes-natural-language", b"en");
                ipp.push(0x02);
                push_attr(&mut ipp, 0x21, "job-id", &5i32.to_be_bytes());
                ipp.push(0x03);
                let mut resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n",
                    ipp.len()
                )
                .into_bytes();
                resp.extend_from_slice(&ipp);
                sock.write_all(&resp).await.expect("write");
            }
        }
        received
    });
    (port, handle)
}

fn short_timeouts() -> PrintTimeouts {
    PrintTimeouts {
        total: std::time::Duration::from_secs(10),
        reply_wait: std::time::Duration::from_millis(300),
        reply_wait_after_close: std::time::Duration::from_millis(300),
    }
}

#[tokio::test]
async fn printer_that_never_replies_finishes_as_sent_unconfirmed() {
    let (port, handle) = spawn_silent_printer(SilentMode::NeverReply).await;
    let uri = format!("ipp://127.0.0.1:{port}/ipp/print");
    let pdf = b"%PDF-1.4\n%%EOF\n";
    let doc = LockedBuffer::from_slice_best_effort(pdf);
    let http = reqwest::Client::new();
    let started = std::time::Instant::now();
    let res = print_locked_buffer_with_plan_and_timeouts(
        &http,
        &uri,
        &doc,
        true,
        PrintOptions::default(),
        &PrintPlan::default(),
        short_timeouts(),
    )
    .await
    .expect("no reply is not an error once the whole document was sent");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "does not hang"
    );
    assert!(!res.printer_confirmed);
    assert_eq!(res.job_id, None);
    let received = handle.await.expect("server");
    // `bytes_sent` = IPP header + document; the printer also got the HTTP head before them.
    assert!(
        received > res.bytes_sent,
        "whole job reached the printer ({received} received, {} sent)",
        res.bytes_sent
    );
}

#[tokio::test]
async fn printer_that_replies_after_eof_is_confirmed() {
    let (port, handle) = spawn_silent_printer(SilentMode::ReplyAfterEof).await;
    let uri = format!("ipp://127.0.0.1:{port}/ipp/print");
    let doc = LockedBuffer::from_slice_best_effort(b"%PDF-1.4\n%%EOF\n");
    let http = reqwest::Client::new();
    let res = print_locked_buffer_with_plan_and_timeouts(
        &http,
        &uri,
        &doc,
        true,
        PrintOptions::default(),
        &PrintPlan::default(),
        short_timeouts(),
    )
    .await
    .expect("print");
    handle.await.expect("server");
    assert!(res.printer_confirmed, "reply after half-close is accepted");
    assert_eq!(res.job_id, Some(5));
}

/// Mock printer that reads the whole request (by `Content-Length`), waits `delay`, then
/// either replies (`reply = true`) or closes the connection without a reply.
async fn spawn_delayed_printer(
    delay: std::time::Duration,
    reply: bool,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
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
        tokio::time::sleep(delay).await;
        if reply {
            let mut ipp = vec![0x02, 0x00, 0x00, 0x00, 0, 0, 0, 2, 0x01];
            push_attr(&mut ipp, 0x47, "attributes-charset", b"utf-8");
            push_attr(&mut ipp, 0x48, "attributes-natural-language", b"en");
            ipp.push(0x02);
            push_attr(&mut ipp, 0x21, "job-id", &7i32.to_be_bytes());
            ipp.push(0x03);
            let mut resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n",
                ipp.len()
            )
            .into_bytes();
            resp.extend_from_slice(&ipp);
            sock.write_all(&resp).await.expect("write");
        }
        let _ = sock.shutdown().await;
    });
    (port, handle)
}

#[tokio::test]
async fn printer_that_closes_without_reply_finishes_as_sent_unconfirmed() {
    // Regression: a clean close with no reply after the whole job used to be an
    // "unexpected EOF" print error.
    let (port, handle) = spawn_delayed_printer(std::time::Duration::ZERO, false).await;
    let uri = format!("ipp://127.0.0.1:{port}/ipp/print");
    let doc = LockedBuffer::from_slice_best_effort(b"%PDF-1.4\n%%EOF\n");
    let http = reqwest::Client::new();
    let res = print_locked_buffer_with_plan_and_timeouts(
        &http,
        &uri,
        &doc,
        true,
        PrintOptions::default(),
        &PrintPlan::default(),
        short_timeouts(),
    )
    .await
    .expect("closed without reply after the whole job: sent, not an error");
    handle.await.expect("server");
    assert!(!res.printer_confirmed);
    assert_eq!(res.job_id, None);
}

#[tokio::test]
async fn reply_wait_is_not_cut_short_by_the_send_deadline() {
    // Regression: the reply waits used to share the send deadline, so a job whose sending
    // ended near the deadline failed with "timed out" although the printer had it all.
    let (port, handle) = spawn_delayed_printer(std::time::Duration::from_millis(450), true).await;
    let uri = format!("ipp://127.0.0.1:{port}/ipp/print");
    let doc = LockedBuffer::from_slice_best_effort(b"%PDF-1.4\n%%EOF\n");
    let http = reqwest::Client::new();
    let res = print_locked_buffer_with_plan_and_timeouts(
        &http,
        &uri,
        &doc,
        true,
        PrintOptions::default(),
        &PrintPlan::default(),
        PrintTimeouts {
            total: std::time::Duration::from_millis(300),
            reply_wait: std::time::Duration::from_millis(300),
            reply_wait_after_close: std::time::Duration::from_secs(2),
        },
    )
    .await
    .expect("reply after the send deadline but within the reply waits");
    handle.await.expect("server");
    assert!(res.printer_confirmed);
    assert_eq!(res.job_id, Some(7));
}

/// Like the HP Ink Tank 410: the printer only finishes (and replies) once the kiosk
/// half-closes. With the default timeouts that must happen within a few seconds, not 30.
#[tokio::test]
async fn default_timeouts_half_close_quickly_for_printers_waiting_for_eof() {
    let (port, handle) = spawn_silent_printer(SilentMode::ReplyAfterEof).await;
    let uri = format!("ipp://127.0.0.1:{port}/ipp/print");
    let doc = LockedBuffer::from_slice_best_effort(b"%PDF-1.4\n%%EOF\n");
    let http = reqwest::Client::new();
    let started = std::time::Instant::now();
    let res = print_locked_buffer_with_plan(
        &http,
        &uri,
        &doc,
        true,
        PrintOptions::default(),
        &PrintPlan::default(),
    )
    .await
    .expect("print");
    handle.await.expect("server");
    assert!(res.printer_confirmed);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(6),
        "half-close came after {:?}; EOF-waiting printers would stall mid-page",
        started.elapsed()
    );
}
