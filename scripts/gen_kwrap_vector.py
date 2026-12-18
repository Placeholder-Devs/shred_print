#!/usr/bin/env python3
"""Generate docs/kwrap_test_vector.json: the deterministic KWRAP-v1 reference vector.

KWRAP-v1 wraps the one-time document key K_doc (32 bytes) to the kiosk's ephemeral
X25519 public key `pk_kiosk` so AWS only ever relays an opaque envelope:

    shared  = X25519(sender_esk, pk_kiosk)            # reject all-zero output
    salt    = sender_epk || pk_kiosk                   # 64 bytes
    K_wrap  = HKDF-SHA256(ikm=shared, salt, info="flashpaper/kwrap/v1", L=32)
    ct||tag = AES-256-GCM(K_wrap, nonce(12B), K_doc, aad=session_id UTF-8)
    blob    = 0x01 || sender_epk(32) || nonce(12) || ct(32) || tag(16)   # 93 bytes

This script uses the independent `cryptography` library so Rust and Android are
both checked against a third implementation. Run with any venv that has
`cryptography` installed:

    python3 scripts/gen_kwrap_vector.py > docs/kwrap_test_vector.json
"""

import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 0x01
INFO = b"flashpaper/kwrap/v1"

# Fixed test-only secrets. NEVER reuse these outside tests.
KIOSK_SK = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
SENDER_ESK = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
NONCE = bytes.fromhex("b0b1b2b3b4b5b6b7b8b9babb")
SESSION_ID = "sess-kwrap-test-0001"


def raw_pub(sk: X25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def main() -> None:
    repo = Path(__file__).resolve().parent.parent
    day1 = json.loads((repo / "docs" / "test_vector.json").read_text())
    # Reuse the Day-1 envelope key as K_doc so tests can chain
    # unwrap(blob) -> K_doc -> decrypt(test_vector.json envelope).
    k_doc = bytes.fromhex(day1["key_hex"])

    kiosk_sk = X25519PrivateKey.from_private_bytes(KIOSK_SK)
    sender_sk = X25519PrivateKey.from_private_bytes(SENDER_ESK)
    pk_kiosk = raw_pub(kiosk_sk)
    sender_epk = raw_pub(sender_sk)

    shared = sender_sk.exchange(kiosk_sk.public_key())
    assert shared == kiosk_sk.exchange(sender_sk.public_key())
    assert shared != bytes(32)

    salt = sender_epk + pk_kiosk
    k_wrap = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=INFO).derive(shared)
    aad = SESSION_ID.encode("utf-8")
    ct_and_tag = AESGCM(k_wrap).encrypt(NONCE, k_doc, aad)
    blob = bytes([VERSION]) + sender_epk + NONCE + ct_and_tag
    assert len(blob) == 93

    vector = {
        "scheme": "KWRAP-v1",
        "version_byte_hex": f"{VERSION:02x}",
        "hkdf_info_utf8": INFO.decode(),
        "kiosk_sk_hex": KIOSK_SK.hex(),
        "pk_kiosk_hex": pk_kiosk.hex(),
        "pk_kiosk_b64": base64.b64encode(pk_kiosk).decode(),
        "sender_esk_hex": SENDER_ESK.hex(),
        "sender_epk_hex": sender_epk.hex(),
        "shared_secret_hex": shared.hex(),
        "hkdf_salt_hex": salt.hex(),
        "k_wrap_hex": k_wrap.hex(),
        "nonce_hex": NONCE.hex(),
        "session_id": SESSION_ID,
        "k_doc_hex": k_doc.hex(),
        "ciphertext_and_tag_hex": ct_and_tag.hex(),
        "blob_hex": blob.hex(),
        "wrapped_key_b64": base64.b64encode(blob).decode(),
        "blob_bytes": len(blob),
    }
    print(json.dumps(vector, indent=2))


if __name__ == "__main__":
    main()
