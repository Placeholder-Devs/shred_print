"""KMS-signed split Certificate of Destruction (docs/TECHNICAL_REFERENCE.md §7).

The receipt keeps AWS's own proof (`cloud_proven`) apart from what the
untrusted kiosk reported (`edge_attested`). It is signed with an asymmetric KMS
key (ECC_NIST_P256, ECDSA_SHA_256) over its canonical JSON: every field except
`signature_b64`, keys sorted at every level, no whitespace, UTF-8.

Holds no secrets: no document bytes, keys, hashes or task tokens.
"""

import base64
import json
from decimal import Decimal
from typing import Any, Dict, Mapping, Optional

RECEIPT_VERSION = "1"
SIGNING_ALGORITHM = "ECDSA_SHA_256"

# Exactly these fields go into the receipt (anything else on the session item stays out).
CLOUD_PROVEN_FIELDS = ("s3_deleted", "cedar_revoked", "deleted_at", "shred_reason", "objects_deleted")
EDGE_ATTESTED_FIELDS = (
    "kiosk_id",
    "kiosk_wipe_reported",
    "key_pinned",
    "buffer_pinned",
    "wiped_bytes",
    "attested_at",
)


def to_plain(value: Any) -> Any:
    """Turn DynamoDB values (Decimal, sets) into plain JSON types.

    Receipt numbers are whole numbers; a Decimal must become an int, or the
    canonical JSON would read "1.0"/"Decimal" and no client could rebuild it.
    """
    if isinstance(value, Decimal):
        if value != value.to_integral_value():
            raise ValueError("receipt numbers must be integers")
        return int(value)
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, Mapping):
        return {str(k): to_plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_plain(v) for v in value]
    raise ValueError(f"unsupported receipt value type: {type(value).__name__}")


def canonical_json(receipt: Mapping[str, Any]) -> bytes:
    """Bytes that are signed: all fields except signature_b64, sorted keys, no spaces."""
    unsigned = {k: v for k, v in receipt.items() if k != "signature_b64"}
    return json.dumps(
        to_plain(unsigned), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _pick(source: Mapping[str, Any], fields) -> Dict[str, Any]:
    return {f: to_plain(source[f]) for f in fields if f in source}


def build_unsigned_receipt(item: Mapping[str, Any], kms_key_id: str) -> Dict[str, Any]:
    """Receipt fields for a shredded session item (must already have cloud_proven)."""
    edge: Optional[Mapping[str, Any]] = item.get("edge_attested")
    return {
        "receipt_version": RECEIPT_VERSION,
        "session_id": str(item["session_id"]),
        "cloud_proven": _pick(item["cloud_proven"], CLOUD_PROVEN_FIELDS),
        # null when the kiosk never printed (DENIED / TIMEOUT): nothing to attest.
        "edge_attested": _pick(edge, EDGE_ATTESTED_FIELDS) if edge else None,
        "kms_key_id": kms_key_id,
        "signing_algorithm": SIGNING_ALGORITHM,
    }


def sign_receipt(kms_client, item: Mapping[str, Any], kms_key_id: str) -> Dict[str, Any]:
    """Build and KMS-sign the receipt. Returns it with signature_b64 (DER, base64)."""
    receipt = build_unsigned_receipt(item, kms_key_id)
    resp = kms_client.sign(
        KeyId=kms_key_id,
        Message=canonical_json(receipt),
        MessageType="RAW",
        SigningAlgorithm=SIGNING_ALGORITHM,
    )
    receipt["signature_b64"] = base64.b64encode(resp["Signature"]).decode("ascii")
    return receipt
