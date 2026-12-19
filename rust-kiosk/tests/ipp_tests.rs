use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zerotrace_core::ipp::{
    classify_printer, detect_document_format, encode_get_printer_attributes, encode_print_job_header,
    parse_ipp_response, print_locked_buffer, probe_printer, resolve_ipp_http_url, IppError,
    IppValue, HARDCODED_COPIES,
};
use zerotrace_core::{LockedBuffer, PrinterClass};

fn push_attr(buf: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    buf.push(tag);
    buf.extend_from_slice(&(name.len() as u16).to_be_bytes());
    buf.extend_from_slice(name.as_bytes());
    buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buf.extend_from_slice(value);
}

fn build_ipp_printer_attrs_response(
    request_id: i32,
    status_code: u16,
    printer_name: &str,
    make_and_model: &str,
    printer_info: &str,
    formats: &[&str],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0x02, 0x00]); // IPP 2.0
    out.extend_from_slice(&status_code.to_be_bytes());
    out.extend_from_slice(&request_id.to_be_bytes());

    out.push(0x01); // operation-attributes-tag
    push_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    push_attr(&mut out, 0x48, "attributes-natural-language", b"en");

    out.push(0x04); // printer-attributes-tag
    push_attr(&mut out, 0x42, "printer-name", printer_name.as_bytes());
    push_attr(
        &mut out,
        0x41,
        "printer-make-and-model",
        make_and_model.as_bytes(),
    );
    push_attr(&mut out, 0x41, "printer-info", printer_info.as_bytes());
    for (idx, fmt) in formats.iter().enumerate() {
        let name = if idx == 0 {
            "document-format-supported"
        } else {
            ""
        };
        push_attr(&mut out, 0x49, name, fmt.as_bytes());
    }
    push_attr(&mut out, 0x23, "printer-state", &3i32.to_be_bytes());
    out.push(0x03); // end-of-attributes-tag
    out
}

fn build_ipp_print_job_response(
    request_id: i32,
    status_code: u16,
    job_id: Option<i32>,
    status_message: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0x02, 0x00]);
    out.extend_from_slice(&status_code.to_be_bytes());
    out.extend_from_slice(&request_id.to_be_bytes());

    out.push(0x01); // operation-attributes-tag
    push_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    push_attr(&mut out, 0x48, "attributes-natural-language", b"en");
    if let Some(msg) = status_message {
        push_attr(&mut out, 0x41, "status-message", msg.as_bytes());
    }

    if let Some(id) = job_id {
        out.push(0x02); // job-attributes-tag
        push_attr(&mut out, 0x21, "job-id", &id.to_be_bytes());
    }
    out.push(0x03);
    out
}

async fn read_http_body(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        let n = socket.read(&mut buf).await.expect("read request");
        assert!(n > 0, "unexpected EOF before HTTP headers");
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let headers_str = String::from_utf8_lossy(&raw[..header_end]);
    let content_length = headers_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .expect("Content-Length header present");

    while raw.len() < header_end + content_length {
        let n = socket.read(&mut buf).await.expect("read body");
        assert!(n > 0, "unexpected EOF while reading HTTP body");
        raw.extend_from_slice(&buf[..n]);
    }
    raw[header_end..header_end + content_length].to_vec()
}

async fn spawn_mock_ipp_server<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
where
    F: Fn(Vec<u8>) -> Vec<u8> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local mock IPP listener");
    let addr = listener.local_addr().expect("local addr");
    let uri = format!("ipp://127.0.0.1:{}/ipp/print", addr.port());

    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept client");
        let body = read_http_body(&mut socket).await;
        let ipp_resp = handler(body);
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            ipp_resp.len()
        );
        socket
            .write_all(http_resp.as_bytes())
            .await
            .expect("write HTTP headers");
        socket
            .write_all(&ipp_resp)
            .await
            .expect("write IPP body");
        socket.shutdown().await.expect("shutdown socket");
    });

    (uri, handle)
}

#[test]
fn unit_resolve_ipp_http_url_allowlist_and_mock_rules() {
    // Loopback MUST be rejected when allow_local_mock == false.
    assert!(matches!(
        resolve_ipp_http_url("ipp://127.0.0.1:631/ipp/print", false),
        Err(IppError::Allowlist(_))
    ));
    assert!(matches!(
        resolve_ipp_http_url("ipp://localhost:631/ipp/print", false),
        Err(IppError::Allowlist(_))
    ));
    assert!(matches!(
        resolve_ipp_http_url("ipp://[::1]:631/ipp/print", false),
        Err(IppError::Allowlist(_))
    ));

    // Virtual / PDF / file targets MUST ALWAYS be rejected even when allow_local_mock == true.
    for forbidden in [
        "Microsoft Print to PDF",
        "ipp://127.0.0.1:631/Microsoft Print to PDF",
        "ipp://localhost:631/cups-pdf",
        "file:///tmp/output.pdf",
        "/dev/null",
        "\\\\.\\LPT1",
        "Microsoft XPS Document Writer",
        "Fax",
        "NUL",
        "OneNote (Desktop)",
        "lpd://127.0.0.1/queue",
        "ipp://0.0.0.0:631/ipp/print",
    ] {
        assert!(
            resolve_ipp_http_url(forbidden, true).is_err(),
            "target '{forbidden}' must be rejected even with allow_local_mock=true"
        );
    }

    // Valid loopback mock URIs when allow_local_mock == true.
    let (http_url, ipp_uri) =
        resolve_ipp_http_url("ipp://127.0.0.1:6310/ipp/print", true).expect("127.0.0.1 allowed");
    assert_eq!(http_url, "http://127.0.0.1:6310/ipp/print");
    assert_eq!(ipp_uri, "ipp://127.0.0.1:6310/ipp/print");

    let (http_url, ipp_uri) =
        resolve_ipp_http_url("ipps://localhost", true).expect("localhost default port+path");
    assert_eq!(http_url, "https://localhost:631/ipp/print");
    assert_eq!(ipp_uri, "ipps://localhost:631/ipp/print");

    let (http_url, ipp_uri) =
        resolve_ipp_http_url("http://[::1]:6310/custom/printer", true).expect("[::1] allowed");
    assert_eq!(http_url, "http://[::1]:6310/custom/printer");
    assert_eq!(ipp_uri, "ipp://[::1]:6310/custom/printer");

    // Non-loopback physical printer allowed when allow_local_mock == false.
    let (http_url, ipp_uri) =
        resolve_ipp_http_url("ipp://192.168.1.50/ipp/print", false).expect("LAN printer allowed");
    assert_eq!(http_url, "http://192.168.1.50:631/ipp/print");
    assert_eq!(ipp_uri, "ipp://192.168.1.50:631/ipp/print");
}

#[test]
fn unit_detect_document_format_and_hardcoded_copies() {
    assert_eq!(HARDCODED_COPIES, 1);
    assert_eq!(detect_document_format(b"%PDF-1.7\n..."), "application/pdf");
    assert_eq!(
        detect_document_format(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00]),
        "image/png"
    );
    assert_eq!(detect_document_format(&[0xFF, 0xD8, 0xFF, 0xE0]), "image/jpeg");
    assert_eq!(
        detect_document_format(b"plain text"),
        "application/octet-stream"
    );

    let header = encode_print_job_header("ipp://192.168.1.50:631/ipp/print", 42, "application/pdf");
    assert_eq!(&header[0..4], &[0x02, 0x00, 0x00, 0x02]);
    assert_eq!(&header[4..8], &42i32.to_be_bytes());
    let expected_copies = [
        0x21u8, 0x00, 0x06, b'c', b'o', b'p', b'i', b'e', b's', 0x00, 0x04, 0x00, 0x00, 0x00, 0x01,
    ];
    assert!(
        header.windows(expected_copies.len()).any(|w| w == expected_copies),
        "Print-Job header must contain binary integer copies=1"
    );
    assert_eq!(*header.last().unwrap(), 0x03);
}

#[test]
fn unit_parse_ipp_response_multivalued_and_classify() {
    let raw = build_ipp_printer_attrs_response(
        9,
        0x0000,
        "HP LaserJet M404dn",
        "HP LaserJet Pro M404dn",
        "Front Desk Direct IPP",
        &["application/pdf", "image/pwg-raster"],
    );
    let parsed = parse_ipp_response(&raw).expect("valid IPP response");
    assert_eq!(parsed.status_code, 0x0000);
    assert_eq!(parsed.request_id, 9);
    assert_eq!(
        parsed.attributes.get("document-format-supported"),
        Some(&vec![
            IppValue::Keyword("application/pdf".to_string()),
            IppValue::Keyword("image/pwg-raster".to_string()),
        ])
    );
    assert_eq!(classify_printer(&parsed), PrinterClass::DirectRamOnlyIpp);

    let get_attrs_req = encode_get_printer_attributes("ipp://printer.local:631/ipp/print", 1);
    assert_eq!(&get_attrs_req[0..4], &[0x02, 0x00, 0x00, 0x0B]);
    assert_eq!(*get_attrs_req.last().unwrap(), 0x03);
}

#[tokio::test]
async fn integration_probe_printer_all_four_classes() {
    let http = reqwest::Client::new();

    let cases = [
        (
            "HP LaserJet Pro",
            "HP LaserJet M404dn",
            "Direct IPP Queue",
            vec!["application/pdf", "image/pwg-raster"],
            PrinterClass::DirectRamOnlyIpp,
        ),
        (
            "CUPS Shared Printer",
            "Generic PostScript",
            "CUPS 2.4.7 Spooler",
            vec!["application/pdf"],
            PrinterClass::DriverSpoolerMode,
        ),
        (
            "Lobby Copier",
            "Xerox WorkCentre 7855",
            "Multifunction Enterprise",
            vec!["application/pdf"],
            PrinterClass::CommercialCopierMfp,
        ),
        (
            "Legacy Serial Printer",
            "DotMatrix 9000",
            "Plain ASCII only",
            vec!["text/plain"],
            PrinterClass::Unknown,
        ),
    ];

    for (name, model, info, formats, expected_class) in cases {
        let name_s = name.to_string();
        let model_s = model.to_string();
        let info_s = info.to_string();
        let formats_v: Vec<String> = formats.iter().map(|s| s.to_string()).collect();

        let (uri, handle) = spawn_mock_ipp_server(move |req| {
            assert_eq!(&req[0..4], &[0x02, 0x00, 0x00, 0x0B]);
            let req_id = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
            let fmt_refs: Vec<&str> = formats_v.iter().map(String::as_str).collect();
            build_ipp_printer_attrs_response(req_id, 0x0000, &name_s, &model_s, &info_s, &fmt_refs)
        })
        .await;

        let probed = probe_printer(&http, &uri, true)
            .await
            .expect("probe_printer succeeds");
        handle.await.expect("mock server task");

        assert_eq!(probed.class, expected_class);
        assert_eq!(probed.name, name);
        assert_eq!(probed.make_and_model.as_deref(), Some(model));
        assert_eq!(probed.supported_formats, formats);
    }
}

/// Some printer firmware (seen live on an HP Ink Tank Wireless 410) only recognises
/// Title-Case HTTP header names: with a lowercase `content-length` it never reads the
/// body and the probe times out. This mock answers 400 instead of hanging.
#[tokio::test]
async fn integration_probe_printer_sends_title_case_headers() {
    let http = reqwest::Client::new();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local mock IPP listener");
    let addr = listener.local_addr().expect("local addr");
    let uri = format!("ipp://127.0.0.1:{}/ipp/print", addr.port());

    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept client");
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end = loop {
            let n = socket.read(&mut buf).await.expect("read request");
            assert!(n > 0, "unexpected EOF before HTTP headers");
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
        let title_case = headers.lines().any(|l| l.starts_with("Content-Length:"))
            && headers.lines().any(|l| l.starts_with("Content-Type:"))
            && headers.lines().any(|l| l.starts_with("Host:"));
        let http_resp = if title_case {
            let content_length: usize = headers
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length:"))
                .and_then(|v| v.trim().parse().ok())
                .expect("Content-Length value");
            while raw.len() < header_end + content_length {
                let n = socket.read(&mut buf).await.expect("read body");
                assert!(n > 0, "unexpected EOF while reading HTTP body");
                raw.extend_from_slice(&buf[..n]);
            }
            let req = &raw[header_end..header_end + content_length];
            let req_id = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
            let body = build_ipp_printer_attrs_response(
                req_id,
                0x0000,
                "HP834D44",
                "HP Ink Tank Wireless 410 series",
                "",
                &["image/jpeg", "image/pwg-raster"],
            );
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            out.extend_from_slice(&body);
            out
        } else {
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        };
        socket.write_all(&http_resp).await.expect("write response");
        socket.shutdown().await.expect("shutdown socket");
    });

    let probed = probe_printer(&http, &uri, true)
        .await
        .expect("probe succeeds against a printer that needs Title-Case headers");
    handle.await.expect("mock server task");
    assert_eq!(
        probed.make_and_model.as_deref(),
        Some("HP Ink Tank Wireless 410 series")
    );
    assert_eq!(probed.class, PrinterClass::DirectRamOnlyIpp);
}

#[tokio::test]
async fn integration_print_locked_buffer_streams_pdf_with_copies_1() {
    let http = reqwest::Client::new();
    let pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    let locked = LockedBuffer::from_slice_best_effort(pdf_bytes);

    let captured_req = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured_req);

    let (uri, handle) = spawn_mock_ipp_server(move |req| {
        let req_id = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
        *captured_clone.lock().unwrap() = req;
        build_ipp_print_job_response(req_id, 0x0000, Some(77), Some("successful-ok"))
    })
    .await;

    let result = print_locked_buffer(&http, &uri, &locked, true)
        .await
        .expect("print_locked_buffer succeeds");
    handle.await.expect("mock server task");

    assert_eq!(result.status_code, 0x0000);
    assert_eq!(result.job_id, Some(77));
    assert_eq!(result.document_format, "application/pdf");
    assert_eq!(result.copies, 1);

    let req = captured_req.lock().unwrap();
    assert_eq!(result.bytes_sent, req.len());
    // Verify Print-Job op code 0x0002
    assert_eq!(&req[0..4], &[0x02, 0x00, 0x00, 0x02]);
    // Verify binary integer copies=1 attribute
    let copies_attr = [
        0x21u8, 0x00, 0x06, b'c', b'o', b'p', b'i', b'e', b's', 0x00, 0x04, 0x00, 0x00, 0x00, 0x01,
    ];
    assert!(req.windows(copies_attr.len()).any(|w| w == copies_attr));
    // Verify document-format application/pdf
    assert!(req
        .windows(b"application/pdf".len())
        .any(|w| w == b"application/pdf"));
    // Verify exact PDF bytes follow the end-of-attributes tag 0x03
    assert!(req.ends_with(pdf_bytes));
}

#[tokio::test]
async fn integration_print_locked_buffer_rejects_error_status_0406() {
    let http = reqwest::Client::new();
    let locked = LockedBuffer::from_slice_best_effort(b"%PDF-1.4\n%%EOF\n");

    let (uri, handle) = spawn_mock_ipp_server(move |req| {
        let req_id = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
        build_ipp_print_job_response(
            req_id,
            0x0406,
            None,
            Some("client-error-not-found"),
        )
    })
    .await;

    let err = print_locked_buffer(&http, &uri, &locked, true)
        .await
        .expect_err("0x0406 must return IppError::ServerStatus");
    handle.await.expect("mock server task");

    match err {
        IppError::ServerStatus {
            status_code,
            message,
        } => {
            assert_eq!(status_code, 0x0406);
            assert_eq!(message.as_deref(), Some("client-error-not-found"));
        }
        other => panic!("expected ServerStatus, got {other:?}"),
    }
}

#[tokio::test]
async fn integration_probe_printer_rejects_virtual_metadata_on_innocent_uri() {
    let http = reqwest::Client::new();

    for (name, model, info) in [
        ("Office Printer", "Microsoft Print to PDF", "Room 101"),
        ("CUPS Queue", "CUPS-PDF", "Shared printer"),
        ("Floor 2 Printer", "Generic Driver", "Print to File"),
    ] {
        let name_s = name.to_string();
        let model_s = model.to_string();
        let info_s = info.to_string();

        let (uri, handle) = spawn_mock_ipp_server(move |req| {
            let req_id = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
            build_ipp_printer_attrs_response(
                req_id,
                0x0000,
                &name_s,
                &model_s,
                &info_s,
                &["application/pdf"],
            )
        })
        .await;

        let err = probe_printer(&http, &uri, true)
            .await
            .expect_err("virtual driver metadata must be rejected");
        handle.await.expect("mock server task");
        assert!(
            matches!(err, IppError::Allowlist(_)),
            "expected IppError::Allowlist for ({name}, {model}, {info}), got {err:?}"
        );
    }
}

#[tokio::test]
async fn integration_probe_printer_does_not_follow_302_redirect() {
    let http = reqwest::Client::new(); // Default client follows redirects.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redirect mock");
    let addr = listener.local_addr().expect("local addr");
    let uri = format!("ipp://127.0.0.1:{}/ipp/print", addr.port());

    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept client");
        let _body = read_http_body(&mut socket).await;
        let http_resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/ipp/print\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        socket
            .write_all(http_resp.as_bytes())
            .await
            .expect("write 302 response");
        socket.shutdown().await.expect("shutdown socket");
    });

    let err = probe_printer(&http, &uri, true)
        .await
        .expect_err("302 redirect must not be followed");
    handle.await.expect("mock redirect server task");

    match err {
        IppError::Protocol(msg) => assert!(
            msg.contains("302"),
            "expected 302 status in protocol error, got '{msg}'"
        ),
        other => panic!("expected IppError::Protocol(302), got {other:?}"),
    }
}

#[tokio::test]
async fn integration_print_locked_buffer_handles_chunked_response_and_rejects_302() {
    let http = reqwest::Client::new();
    let locked = LockedBuffer::from_slice_best_effort(b"%PDF-1.4\n%%EOF\n");

    // 1. Chunked 200 OK response over direct TCP HTTP/1.1 path.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind chunked mock");
    let addr = listener.local_addr().expect("local addr");
    let uri = format!("ipp://127.0.0.1:{}/ipp/print", addr.port());
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept client");
        let req = read_http_body(&mut socket).await;
        let req_id = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
        let ipp_resp = build_ipp_print_job_response(req_id, 0x0000, Some(91), None);
        let mid = ipp_resp.len() / 2;
        let (first, second) = ipp_resp.split_at(mid);
        let mut raw_resp = Vec::new();
        raw_resp.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        );
        raw_resp.extend_from_slice(format!("{:x}\r\n", first.len()).as_bytes());
        raw_resp.extend_from_slice(first);
        raw_resp.extend_from_slice(b"\r\n");
        raw_resp.extend_from_slice(format!("{:x}\r\n", second.len()).as_bytes());
        raw_resp.extend_from_slice(second);
        raw_resp.extend_from_slice(b"\r\n0\r\n\r\n");
        socket.write_all(&raw_resp).await.expect("write chunked");
        socket.shutdown().await.expect("shutdown socket");
    });

    let res = print_locked_buffer(&http, &uri, &locked, true)
        .await
        .expect("chunked Print-Job succeeds");
    handle.await.expect("chunked server task");
    assert_eq!(res.job_id, Some(91));
    assert_eq!(res.copies, 1);

    // 2. 302 redirect rejected without following.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redirect mock");
    let addr = listener.local_addr().expect("local addr");
    let uri = format!("ipp://127.0.0.1:{}/ipp/print", addr.port());
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept client");
        let _req = read_http_body(&mut socket).await;
        let http_resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/ipp/print\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        socket.write_all(http_resp.as_bytes()).await.expect("write 302");
        socket.shutdown().await.expect("shutdown socket");
    });

    let err = print_locked_buffer(&http, &uri, &locked, true)
        .await
        .expect_err("302 redirect must be rejected");
    handle.await.expect("redirect server task");
    match err {
        IppError::Protocol(msg) => assert!(msg.contains("302"), "got '{msg}'"),
        other => panic!("expected IppError::Protocol(302), got {other:?}"),
    }
}
