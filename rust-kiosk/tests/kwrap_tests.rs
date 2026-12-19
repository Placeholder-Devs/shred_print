//! KWRAP-v1 interop tests against `docs/kwrap_test_vector.json`, which is generated
//! by an independent implementation (Python `cryptography`, scripts/gen_kwrap_vector.py).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::Deserialize;
use zerotrace_core::{
    decrypt_envelope, derive_sas, verify_all_zero_volatile, verify_wiped, wrap_k_doc,
    wrap_k_doc_with, KioskKeypair, KwrapError, KWRAP_BLOB_LEN,
};

#[derive(Debug, Deserialize)]
struct KwrapVector {
    scheme: String,
    hkdf_info_utf8: String,
    kiosk_sk_hex: String,
    pk_kiosk_hex: String,
    pk_kiosk_b64: String,
    sender_esk_hex: String,
    nonce_hex: String,
    session_id: String,
    k_doc_hex: String,
    blob_hex: String,
    wrapped_key_b64: String,
    blob_bytes: usize,
}

#[derive(Debug, Deserialize)]
struct Day1Vector {
    key_hex: String,
    plaintext_hex: String,
    envelope_hex: String,
}

#[derive(Debug, Deserialize)]
struct SasVector {
    scheme: String,
    domain_separator: String,
    alphabet: String,
    session_id: String,
    pk_kiosk_hex: String,
    pk_kiosk_b64: String,
    sas: String,
}

fn kwrap_vector() -> KwrapVector {
    serde_json::from_str(include_str!("../../docs/kwrap_test_vector.json")).expect("valid kwrap vector")
}

fn day1_vector() -> Day1Vector {
    serde_json::from_str(include_str!("../../docs/test_vector.json")).expect("valid day-1 vector")
}

fn sas_vector() -> SasVector {
    serde_json::from_str(include_str!("../../docs/sas_test_vector.json")).expect("valid sas vector")
}

fn arr<const N: usize>(hex_str: &str) -> [u8; N] {
    hex::decode(hex_str).expect("hex").try_into().expect("length")
}

#[test]
fn kwrap_kiosk_public_key_matches_reference() {
    let tv = kwrap_vector();
    assert_eq!(tv.scheme, "KWRAP-v1");
    assert_eq!(tv.hkdf_info_utf8, "flashpaper/kwrap/v1");
    let kp = KioskKeypair::from_secret_bytes(&arr::<32>(&tv.kiosk_sk_hex));
    assert_eq!(hex::encode(kp.public_key()), tv.pk_kiosk_hex);
    assert_eq!(kp.public_key_b64(), tv.pk_kiosk_b64);
    let dbg = format!("{kp:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(&tv.kiosk_sk_hex));
}

#[test]
fn kwrap_deterministic_wrap_is_byte_exact_with_reference() {
    let tv = kwrap_vector();
    let blob = wrap_k_doc_with(
        &arr::<32>(&tv.pk_kiosk_hex),
        &arr::<32>(&tv.k_doc_hex),
        &tv.session_id,
        &arr::<32>(&tv.sender_esk_hex),
        &arr::<12>(&tv.nonce_hex),
    )
    .expect("wrap succeeds");
    assert_eq!(blob.len(), tv.blob_bytes);
    assert_eq!(blob.len(), KWRAP_BLOB_LEN);
    assert_eq!(hex::encode(blob), tv.blob_hex);
}

#[test]
fn kwrap_day1_gate_unwrap_decrypt_and_wipe() {
    // The full Day-1 zero-knowledge chain: unwrap the phone's blob with the kiosk's
    // RAM-resident X25519 key, decrypt the document envelope, wipe everything to 0x00.
    let tv = kwrap_vector();
    let d1 = day1_vector();
    let mut kp = KioskKeypair::from_secret_bytes(&arr::<32>(&tv.kiosk_sk_hex));
    assert!(kp.key_pinned(), "kiosk secret must be OS-locked on the dev host");

    let mut k_doc = kp
        .unwrap_k_doc_b64(&tv.wrapped_key_b64, &tv.session_id)
        .expect("reference blob unwraps");
    assert!(k_doc.has_os_mlock());
    assert_eq!(hex::encode(k_doc.as_slice()), d1.key_hex);

    let envelope = hex::decode(&d1.envelope_hex).unwrap();
    let key: &[u8; 32] = k_doc.as_slice().try_into().unwrap();
    let mut plaintext = decrypt_envelope(key, &envelope).expect("envelope decrypts");
    assert_eq!(hex::encode(plaintext.as_slice()), d1.plaintext_hex);

    assert!(verify_wiped(&mut plaintext));
    assert!(verify_wiped(&mut k_doc));
    assert!(verify_all_zero_volatile(k_doc.as_slice()));
    assert!(kp.wipe_secret());
    assert_eq!(
        kp.unwrap_k_doc_b64(&tv.wrapped_key_b64, &tv.session_id).unwrap_err(),
        KwrapError::KeyWiped
    );
}

#[test]
fn kwrap_rejects_wrong_session_tamper_and_malformed_blobs() {
    let tv = kwrap_vector();
    let kp = KioskKeypair::from_secret_bytes(&arr::<32>(&tv.kiosk_sk_hex));
    let blob = hex::decode(&tv.blob_hex).unwrap();

    // Wrong session id (AAD binding stops cross-session replay of a wrapped key).
    assert_eq!(
        kp.unwrap_k_doc(&blob, "some-other-session").unwrap_err(),
        KwrapError::UnwrapFailed
    );

    // Any single-byte flip in sender_epk / nonce / ct / tag must fail.
    for idx in [1usize, 32, 33, 44, 45, 76, 77, 92] {
        let mut t = blob.clone();
        t[idx] ^= 0x01;
        let err = kp.unwrap_k_doc(&t, &tv.session_id).unwrap_err();
        assert!(
            matches!(err, KwrapError::UnwrapFailed | KwrapError::LowOrderPoint),
            "flip at {idx} must fail, got {err:?}"
        );
    }

    // Version byte, length and base64 checks.
    let mut bad_version = blob.clone();
    bad_version[0] = 0x02;
    assert_eq!(kp.unwrap_k_doc(&bad_version, &tv.session_id).unwrap_err(), KwrapError::BadVersion(0x02));
    assert!(matches!(
        kp.unwrap_k_doc(&blob[..92], &tv.session_id).unwrap_err(),
        KwrapError::BadLength { expected: 93, actual: 92 }
    ));
    assert_eq!(kp.unwrap_k_doc_b64("not base64!!", &tv.session_id).unwrap_err(), KwrapError::BadBase64);

    // A different kiosk key cannot unwrap.
    let other = KioskKeypair::generate().unwrap();
    assert_eq!(other.unwrap_k_doc(&blob, &tv.session_id).unwrap_err(), KwrapError::UnwrapFailed);
}

#[test]
fn kwrap_rejects_low_order_sender_key() {
    let tv = kwrap_vector();
    let kp = KioskKeypair::from_secret_bytes(&arr::<32>(&tv.kiosk_sk_hex));
    // An all-zero sender public key is a low-order point: shared secret = 0.
    let mut blob = hex::decode(&tv.blob_hex).unwrap();
    blob[1..33].fill(0);
    assert_eq!(kp.unwrap_k_doc(&blob, &tv.session_id).unwrap_err(), KwrapError::LowOrderPoint);
}

#[test]
fn kwrap_random_round_trip_with_fresh_keys() {
    let kp = KioskKeypair::generate().expect("keygen");
    let k_doc = [0x5Au8; 32];
    let a = wrap_k_doc(&kp.public_key(), &k_doc, "sess-rt").unwrap();
    let b = wrap_k_doc(&kp.public_key(), &k_doc, "sess-rt").unwrap();
    assert_ne!(a, b, "fresh sender key + nonce per wrap");
    assert_eq!(kp.unwrap_k_doc(&a, "sess-rt").unwrap().as_slice(), &k_doc);
    assert_eq!(kp.unwrap_k_doc(&b, "sess-rt").unwrap().as_slice(), &k_doc);
}

#[test]
fn sas_matches_kwrap_vector_and_validates_properties() {
    let tv = kwrap_vector();
    let sv = sas_vector();
    assert_eq!(sv.scheme, "SAS-v1");
    assert_eq!(sv.domain_separator, "shredprint/sas/v1|");
    assert_eq!(sv.session_id, tv.session_id);
    assert_eq!(sv.pk_kiosk_b64, tv.pk_kiosk_b64);

    let pk_bytes: [u8; 32] = B64
        .decode(&sv.pk_kiosk_b64)
        .expect("base64 pk_kiosk")
        .try_into()
        .expect("32-byte pk_kiosk");
    assert_eq!(hex::encode(pk_bytes), sv.pk_kiosk_hex);

    let sas = derive_sas(&sv.session_id, &pk_bytes);
    assert_eq!(sas, sv.sas);
    assert_eq!(derive_sas(&sv.session_id, &pk_bytes), sas, "deterministic");

    // KioskKeypair convenience method agrees with derive_sas.
    let kp = KioskKeypair::from_secret_bytes(&arr::<32>(&tv.kiosk_sk_hex));
    assert_eq!(kp.sas(&sv.session_id), sas);

    // Format check: XXX-XXX using strictly Crockford Base32 (no I, L, O, U).
    assert_eq!(sas.len(), 7);
    assert_eq!(sas.as_bytes()[3], b'-');
    for (idx, ch) in sas.chars().enumerate() {
        if idx == 3 {
            continue;
        }
        assert!(
            sv.alphabet.contains(ch),
            "SAS char '{ch}' is not in Crockford Base32 alphabet"
        );
    }

    // Sensitivity to session_id and pk_kiosk.
    assert_ne!(derive_sas("sess-kwrap-test-0002", &pk_bytes), sas);
    let mut flipped_pk = pk_bytes;
    flipped_pk[0] ^= 0x01;
    assert_ne!(derive_sas(&sv.session_id, &flipped_pk), sas);
}
