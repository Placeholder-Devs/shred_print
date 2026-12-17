use aes_gcm::{AeadInPlace, Aes256Gcm, Key, KeyInit, Nonce};
use serde::Deserialize;
use zerotrace_core::{
    check_memlock_limit, decrypt_envelope, get_memlock_limit, is_printer_allowed,
    printer_allowlist, verify_all_zero_volatile, verify_wiped, CryptoError, LockedBuffer,
    PrinterError, MIN_ENVELOPE_LEN,
};

#[derive(Debug, Deserialize)]
struct ReferenceVector {
    algorithm: String,
    aad_hex: String,
    key_hex: String,
    nonce_hex: String,
    plaintext_utf8: String,
    plaintext_hex: String,
    ciphertext_and_tag_hex: String,
    envelope_hex: String,
    nonce_bytes: usize,
    tag_bytes: usize,
    plaintext_bytes: usize,
    envelope_bytes: usize,
}

fn load_reference_vector() -> ReferenceVector {
    let raw = include_str!("../../docs/test_vector.json");
    serde_json::from_str(raw).expect("docs/test_vector.json must be valid JSON")
}

fn decode_key_32(hex_str: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_str).expect("valid key hex");
    bytes.try_into().expect("32-byte key")
}

#[test]
fn test_vector_bit_for_bit_decryption_in_locked_memory() {
    let tv = load_reference_vector();
    assert_eq!(tv.algorithm, "AES-256-GCM");
    assert_eq!(tv.aad_hex, "");
    assert_eq!(tv.nonce_bytes, 12);
    assert_eq!(tv.tag_bytes, 16);

    let key = decode_key_32(&tv.key_hex);
    let expected_plaintext = hex::decode(&tv.plaintext_hex).expect("valid plaintext_hex");
    let envelope = hex::decode(&tv.envelope_hex).expect("valid envelope_hex");

    assert_eq!(expected_plaintext.len(), tv.plaintext_bytes);
    assert_eq!(envelope.len(), tv.envelope_bytes);
    assert_eq!(
        format!("{}{}", tv.nonce_hex, tv.ciphertext_and_tag_hex),
        tv.envelope_hex
    );

    let mut decrypted = decrypt_envelope(&key, &envelope).expect("reference vector must decrypt");
    assert!(decrypted.is_locked());
    assert!(decrypted.has_os_mlock());
    assert_eq!(decrypted.len(), tv.plaintext_bytes);
    assert_eq!(decrypted.as_slice(), expected_plaintext.as_slice());
    assert_eq!(
        std::str::from_utf8(decrypted.as_slice()).expect("valid utf8"),
        tv.plaintext_utf8
    );

    assert!(!verify_all_zero_volatile(decrypted.as_slice()));
    assert!(verify_wiped(&mut decrypted));
    assert_eq!(decrypted.len(), tv.plaintext_bytes);
    assert!(verify_all_zero_volatile(decrypted.as_slice()));
}

#[test]
fn test_empty_plaintext_28_byte_envelope_valid() {
    let key = [0x42u8; 32];
    let nonce_bytes = [0x11u8; 12];
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let mut buf = Vec::new();
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), b"", &mut buf)
        .expect("empty plaintext encryption succeeds");

    let mut envelope = Vec::with_capacity(MIN_ENVELOPE_LEN);
    envelope.extend_from_slice(&nonce_bytes);
    envelope.extend_from_slice(tag.as_slice());
    assert_eq!(envelope.len(), 28);

    let mut decrypted = decrypt_envelope(&key, &envelope).expect("28-byte envelope decrypts");
    assert_eq!(decrypted.len(), 0);
    assert!(decrypted.is_locked());
    assert!(verify_wiped(&mut decrypted));
}

#[test]
fn test_tampered_and_truncated_envelopes_rejected() {
    let tv = load_reference_vector();
    let key = decode_key_32(&tv.key_hex);
    let valid_envelope = hex::decode(&tv.envelope_hex).expect("valid envelope_hex");

    // 1. Tampered authentication tag (last byte flipped)
    let mut tampered_tag = valid_envelope.clone();
    let last = tampered_tag.len() - 1;
    tampered_tag[last] ^= 0x01;
    assert!(matches!(
        decrypt_envelope(&key, &tampered_tag),
        Err(CryptoError::DecryptionFailed)
    ));

    // 2. Tampered ciphertext (byte inside ct region flipped)
    let mut tampered_ct = valid_envelope.clone();
    tampered_ct[15] ^= 0x80;
    assert!(matches!(
        decrypt_envelope(&key, &tampered_ct),
        Err(CryptoError::DecryptionFailed)
    ));

    // 3. Tampered nonce (byte inside 12B nonce flipped)
    let mut tampered_nonce = valid_envelope.clone();
    tampered_nonce[0] ^= 0x04;
    assert!(matches!(
        decrypt_envelope(&key, &tampered_nonce),
        Err(CryptoError::DecryptionFailed)
    ));

    // 4. Wrong key
    let mut wrong_key = key;
    wrong_key[31] ^= 0xff;
    assert!(matches!(
        decrypt_envelope(&wrong_key, &valid_envelope),
        Err(CryptoError::DecryptionFailed)
    ));

    // 5. Truncated envelopes (< 28 bytes)
    for len in [0usize, 1, 12, 27] {
        let truncated = &valid_envelope[..len];
        match decrypt_envelope(&key, truncated) {
            Err(CryptoError::EnvelopeTooShort { actual, minimum }) => {
                assert_eq!(actual, len);
                assert_eq!(minimum, 28);
            }
            other => panic!("expected EnvelopeTooShort for len={len}, got {other:?}"),
        }
    }
}

#[test]
fn test_mlock_rlimit_and_volatile_zeroize_wipe() {
    let limit = get_memlock_limit().expect("getrlimit(RLIMIT_MEMLOCK) must succeed");
    assert!(
        limit.soft_bytes.is_none() || limit.soft_bytes.unwrap() >= 65_536,
        "expected >= 64 KiB RLIMIT_MEMLOCK on host, got {limit:?}"
    );
    check_memlock_limit(65_536).expect("64 KiB memlock check must pass");

    let secret = b"ZeroTrace-Sensitive-Print-Document-Payload-64B-Check-9876543210";
    let mut buf = LockedBuffer::from_slice(secret).expect("mlock must succeed on this host");
    assert!(buf.has_os_mlock());
    assert!(buf.is_locked());
    assert_eq!(buf.len(), secret.len());
    assert_eq!(buf.as_slice(), secret);

    // Debug output must redact secret material.
    let dbg = format!("{buf:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("ZeroTrace-Sensitive"));

    // Verify buffer is initially non-zero, then wiped to 0x00 via volatile reads.
    assert!(!verify_all_zero_volatile(buf.as_slice()));
    assert!(verify_wiped(&mut buf));
    assert_eq!(buf.len(), secret.len());
    assert!(verify_all_zero_volatile(buf.as_slice()));

    // Allocate and drop a multi-page (64 KiB) locked buffer to exercise munlock path.
    let large = LockedBuffer::new_zeroed(65_536).expect("64 KiB mlock must succeed");
    assert!(large.has_os_mlock());
    drop(large);
}

#[test]
fn test_printer_allowlist_allow_and_deny_matrix() {
    let allowed = [
        "HP_LaserJet_M404",
        "Brother_HL_L2350DW",
        "Canon_iR-ADV_C5550i",
        "ipp://192.168.1.50/ipp/print",
        "ipps://printer01.corp.internal:631/ipp/print",
        "socket://10.20.30.40:9100",
        "lpd://192.168.10.25/lp",
        "usb://HP/LaserJet%20M404dn?serial=VNB3K12345",
    ];

    for target in allowed {
        assert!(
            is_printer_allowed(target),
            "expected physical/network target '{target}' to be allowed: {:?}",
            printer_allowlist(target)
        );
    }

    let denied = [
        "",
        "   ",
        "HP\nInjected",
        "Print to PDF",
        "print to pdf",
        "PRINT TO PDF",
        "Microsoft Print to PDF",
        "microsoft print to pdf",
        "XPS",
        "xps",
        "Microsoft XPS Document Writer",
        "MICROSOFT XPS DOCUMENT WRITER",
        "cups-pdf",
        "CUPS-PDF",
        "pdf",
        "PDF",
        "Save as PDF",
        "ipp://192.168.1.50/printers/cups-pdf",
        "file:///tmp/output.ps",
        "FILE:///var/tmp/doc.pdf",
        "/tmp/secret.out",
        "localhost",
        "LOCALHOST",
        "ipp://localhost:631/printers/HP_LaserJet_M404",
        "http://printer.localhost/ipp",
        "127.0.0.1",
        "ipp://127.0.0.1:631/ipp/print",
        "socket://127.0.0.42:9100",
        "::1",
        "[::1]",
        "ipp://[::1]:631/ipp/print",
        "http://[0:0:0:0:0:0:0:1]:631/ipp/print",
        "0.0.0.0",
        "ipp://0.0.0.0:631/ipp/print",
        "Send To OneNote 2016",
        "Fax",
        "Microsoft Fax",
        "/dev/null",
    ];

    for target in denied {
        let res = printer_allowlist(target);
        assert!(
            res.is_err(),
            "expected forbidden/virtual/loopback target '{target}' to be rejected"
        );
        assert!(!is_printer_allowed(target));
        if target.trim().is_empty() {
            assert_eq!(res.unwrap_err(), PrinterError::EmptyTarget);
        }
    }
}
