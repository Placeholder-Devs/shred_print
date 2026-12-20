"""Receipt routes for ApiFn (docs/TECHNICAL_REFERENCE.md §3, §7).

- GET /v1/sessions/{session_id}/receipt : the owner's KMS-signed split receipt
- GET /v1/receipts/public-key           : the receipt-signing public key, to verify it

ApiFn only reads the receipt ShredderFn stored; it never signs. Its KMS rights
are kms:GetPublicKey on the receipt key only.
"""

import base64
import json
import os
from typing import Any, Callable, Dict, Mapping, Optional

import boto3

from shredder_fn.receipt import SIGNING_ALGORITHM, to_plain

_KMS_CLIENT = None
# The key never changes for a deployed stack: cache it for the warm Lambda.
_PUBLIC_KEY_CACHE: Dict[str, Dict[str, str]] = {}


def _get_kms_client():
    global _KMS_CLIENT
    if _KMS_CLIENT is None:
        _KMS_CLIENT = boto3.client("kms")
    return _KMS_CLIENT


def _json(status_code: int, payload: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(payload),
    }


def _error(status_code: int, code: str, message: str) -> Dict[str, Any]:
    return _json(status_code, {"error": code, "message": message})


def handle_get_receipt(
    session_id: str,
    caller_id: str,
    get_session_meta: Callable[[str], Optional[Mapping[str, Any]]],
    is_safe_segment: Callable[[Any], bool],
) -> Dict[str, Any]:
    if not is_safe_segment(session_id):
        return _error(400, "invalid_session_id", "Invalid session_id")
    item = get_session_meta(session_id)
    if not item:
        return _error(404, "not_found", "Session not found")
    if item.get("owner_id") != caller_id:
        return _error(403, "forbidden", "Only the session owner may read its receipt")
    receipt = item.get("receipt")
    if not receipt:
        return _error(409, "receipt_not_ready", "Session is not shredded yet; retry shortly")
    return _json(200, to_plain(receipt))


def handle_get_public_key() -> Dict[str, Any]:
    key_id = os.environ.get("RECEIPT_KEY_ID", "").strip()
    if not key_id:
        return _error(503, "receipts_unavailable", "Receipt signing is not configured")
    cached = _PUBLIC_KEY_CACHE.get(key_id)
    if cached is None:
        resp = _get_kms_client().get_public_key(KeyId=key_id)
        cached = {
            # Same value ShredderFn writes into every receipt's kms_key_id.
            "kms_key_id": key_id,
            "signing_algorithm": SIGNING_ALGORITHM,
            "public_key_spki_b64": base64.b64encode(resp["PublicKey"]).decode("ascii"),
        }
        _PUBLIC_KEY_CACHE[key_id] = cached
    return _json(200, cached)
