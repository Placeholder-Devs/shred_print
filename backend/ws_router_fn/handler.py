"""ZeroTrace WebSocket Router Lambda handler (WsRouterFn).

Trust model:
- A connection's role (`owner` | `kiosk`) and session binding come from the
  server-side CONN# item, never from message bodies.
- Owners connect with `?session_id=&role=owner&user_id=`; `user_id` must equal
  the session owner. Until a Cognito `$connect` authorizer is attached this is
  self-asserted, i.e. the same trust level as the X-ZeroTrace-Dev-Auth header.
- Kiosks connect with `?role=kiosk&user_id=<kiosk_id>` and join a session only by
  `pair`-ing with the release code. The first kiosk to pair wins; others get 409.
- Key material (`pk_kiosk_b64`, `wrapped_key_b64`) is relayed in memory only and
  is NEVER written to DynamoDB or S3.
"""

import base64
import binascii
import json
import os
import time
from typing import Any, Dict, List, Mapping, Optional

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

VALID_ROLES = ("owner", "kiosk")
PRINTER_CLASSES = (
    "Direct RAM-Only IPP",
    "Driver-Spooler Mode",
    "Commercial Copier / MFP",
    "Unknown",
)
X25519_KEY_LEN = 32
KWRAP_VERSION = 0x01
KWRAP_BLOB_LEN = 93  # 0x01 || sender_epk(32) || nonce(12) || ct(32) || tag(16)
_GONE_STATUSES = ("DENIED", "WIPED", "EXPIRED")

_DDB_RESOURCE = None


def _get_table():
    global _DDB_RESOURCE
    if _DDB_RESOURCE is None:
        _DDB_RESOURCE = boto3.resource("dynamodb")
    return _DDB_RESOURCE.Table(os.environ["TABLE_NAME"])


def _get_mgmt_client(event: Mapping[str, Any]):
    req_ctx = event.get("requestContext") or {}
    domain_name = req_ctx.get("domainName")
    stage = req_ctx.get("stage")
    if domain_name and stage:
        endpoint_url = f"https://{domain_name}/{stage}"
    else:
        endpoint_url = os.environ["WS_CALLBACK_URL"]
    return boto3.client("apigatewaymanagementapi", endpoint_url=endpoint_url)


def _json_response(status_code: int, payload: Mapping[str, Any]) -> Dict[str, Any]:
    return {"statusCode": status_code, "body": json.dumps(payload)}


def _error(status_code: int, code: str) -> Dict[str, Any]:
    return _json_response(status_code, {"error": code})


def _parse_body(event: Mapping[str, Any]) -> Dict[str, Any]:
    raw = event.get("body")
    if not raw:
        return {}
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, json.JSONDecodeError):
        return {}


def _b64_decode(value: Any) -> Optional[bytes]:
    if not isinstance(value, str) or not value:
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


def _get_connection(connection_id: str) -> Dict[str, Any]:
    return (
        _get_table().get_item(Key={"pk": f"CONN#{connection_id}", "sk": "META"}).get("Item")
        or {}
    )


def _get_session_meta(session_id: str) -> Optional[Dict[str, Any]]:
    if not session_id:
        return None
    return (
        _get_table()
        .get_item(Key={"pk": f"SESSION#{session_id}", "sk": "META"}, ConsistentRead=True)
        .get("Item")
    )


def _is_session_gone(item: Mapping[str, Any], now: int) -> bool:
    if "expires_at" in item and now >= int(item["expires_at"]):
        return True
    return item.get("status") in _GONE_STATUSES


def _list_session_connections(session_id: str) -> List[Dict[str, Any]]:
    table = _get_table()
    resp = table.query(
        KeyConditionExpression=Key("pk").eq(f"SESSION#{session_id}")
        & Key("sk").begins_with("CONN#")
    )
    return resp.get("Items", [])


def _cleanup_stale_connection(connection_id: str, session_id: Optional[str]) -> None:
    table = _get_table()
    table.delete_item(Key={"pk": f"CONN#{connection_id}", "sk": "META"})
    if session_id:
        table.delete_item(
            Key={"pk": f"SESSION#{session_id}", "sk": f"CONN#{connection_id}"}
        )


def _push_to_connections(
    event: Mapping[str, Any],
    connections: List[Mapping[str, Any]],
    payload: Mapping[str, Any],
    session_id: str,
    target_role: Optional[str] = None,
    exclude_connection_id: Optional[str] = None,
    only_connection_id: Optional[str] = None,
) -> int:
    mgmt = _get_mgmt_client(event)
    data = json.dumps(payload).encode("utf-8")

    candidates = [
        c
        for c in connections
        if c.get("connection_id")
        and (exclude_connection_id is None or c["connection_id"] != exclude_connection_id)
        and (only_connection_id is None or c["connection_id"] == only_connection_id)
        and (target_role is None or c.get("role") == target_role)
    ]

    sent = 0
    for conn in candidates:
        conn_id = conn["connection_id"]
        try:
            mgmt.post_to_connection(ConnectionId=conn_id, Data=data)
            sent += 1
        except ClientError as exc:
            status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            code = exc.response.get("Error", {}).get("Code")
            if status == 410 or code == "GoneException":
                _cleanup_stale_connection(conn_id, session_id)
            else:
                raise
    return sent


def _put_connection(connection_id: str, session_id: str, role: str, user_id: str) -> None:
    ttl = int(time.time()) + 3600
    table = _get_table()
    table.put_item(
        Item={
            "pk": f"CONN#{connection_id}",
            "sk": "META",
            "connection_id": connection_id,
            "session_id": session_id,
            "role": role,
            "user_id": user_id,
            "ttl": ttl,
        }
    )
    if session_id:
        table.put_item(
            Item={
                "pk": f"SESSION#{session_id}",
                "sk": f"CONN#{connection_id}",
                "connection_id": connection_id,
                "role": role,
                "ttl": ttl,
            }
        )


def _handle_connect(event: Mapping[str, Any], connection_id: str) -> Dict[str, Any]:
    params = event.get("queryStringParameters") or {}
    session_id = (params.get("session_id") or "").strip()
    role = (params.get("role") or "").strip()
    user_id = (params.get("user_id") or "").strip()

    if role not in VALID_ROLES or not user_id:
        return _error(403, "role_and_user_id_required")

    if role == "owner":
        item = _get_session_meta(session_id)
        if not item or item.get("owner_id") != user_id:
            return _error(403, "not_session_owner")
    else:
        # Kiosks join a session only by pairing with the release code.
        session_id = ""

    _put_connection(connection_id, session_id, role, user_id)
    return _json_response(200, {"status": "connected", "connection_id": connection_id})


def _handle_disconnect(connection_id: str) -> Dict[str, Any]:
    conn_item = _get_connection(connection_id)
    session_id = conn_item.get("session_id") or None
    _cleanup_stale_connection(connection_id, session_id)
    if session_id and conn_item.get("role") == "kiosk":
        # Let the kiosk re-pair after a dropped connection.
        try:
            _get_table().update_item(
                Key={"pk": f"SESSION#{session_id}", "sk": "META"},
                UpdateExpression="REMOVE paired_connection_id",
                ConditionExpression="paired_connection_id = :c",
                ExpressionAttributeValues={":c": connection_id},
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                raise
    return _json_response(200, {"status": "disconnected", "connection_id": connection_id})


def _handle_pair(
    event: Mapping[str, Any], connection_id: str, conn: Mapping[str, Any], body: Mapping[str, Any]
) -> Dict[str, Any]:
    if conn.get("role") != "kiosk":
        return _error(403, "kiosk_role_required")

    code = str(body.get("code") or "").strip().upper()
    if not code:
        return _error(400, "code_required")
    kiosk_id = str(body.get("kiosk_id") or conn.get("user_id") or "").strip()

    code_item = (
        _get_table().get_item(Key={"pk": f"CODE#{code}", "sk": "SESSION"}).get("Item")
    )
    if not code_item:
        return _error(404, "unknown_code")
    session_id = code_item["session_id"]
    requested = str(body.get("session_id") or "").strip()
    if requested and requested != session_id:
        return _error(403, "code_session_mismatch")

    item = _get_session_meta(session_id)
    now = int(time.time())
    if not item or _is_session_gone(item, now) or item.get("status") == "CONSUMED":
        return _error(410, "session_gone")
    if item.get("allowed_kiosk_id") and item["allowed_kiosk_id"] != kiosk_id:
        return _error(403, "wrong_identity")

    # First kiosk to pair wins; the owner sees kiosk_id and can deny.
    try:
        _get_table().update_item(
            Key={"pk": f"SESSION#{session_id}", "sk": "META"},
            UpdateExpression="SET paired_connection_id = :c, paired_kiosk_id = :k",
            ConditionExpression=(
                "attribute_exists(pk) AND "
                "(attribute_not_exists(paired_connection_id) OR paired_connection_id = :c)"
            ),
            ExpressionAttributeValues={":c": connection_id, ":k": kiosk_id},
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return _error(409, "already_paired")
        raise

    _put_connection(connection_id, session_id, "kiosk", conn.get("user_id") or kiosk_id)
    pushed = _push_to_connections(
        event,
        _list_session_connections(session_id),
        {"event": "session.paired", "session_id": session_id, "kiosk_id": kiosk_id},
        session_id=session_id,
    )
    return _json_response(200, {"event": "session.paired", "pushed": pushed})


def _paired_kiosk_session(
    connection_id: str, conn: Mapping[str, Any]
) -> Optional[Dict[str, Any]]:
    if conn.get("role") != "kiosk":
        return None
    item = _get_session_meta(conn.get("session_id") or "")
    if not item or item.get("paired_connection_id") != connection_id:
        return None
    return item


def _owner_session(conn: Mapping[str, Any], body: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    if conn.get("role") != "owner":
        return None
    session_id = conn.get("session_id") or ""
    requested = str(body.get("session_id") or "").strip()
    if requested and requested != session_id:
        return None
    item = _get_session_meta(session_id)
    if not item or item.get("owner_id") != conn.get("user_id"):
        return None
    return item


def _handle_kiosk_pubkey(
    event: Mapping[str, Any], connection_id: str, conn: Mapping[str, Any], body: Mapping[str, Any]
) -> Dict[str, Any]:
    item = _paired_kiosk_session(connection_id, conn)
    if item is None:
        return _error(403, "paired_kiosk_required")
    session_id = item["session_id"]
    if _is_session_gone(item, int(time.time())):
        return _error(410, "session_gone")

    pk = _b64_decode(body.get("pk_kiosk_b64"))
    if pk is None or len(pk) != X25519_KEY_LEN:
        return _error(400, "pk_kiosk_b64_must_be_32_bytes")
    printer_class = body.get("printer_class")
    if printer_class not in PRINTER_CLASSES:
        return _error(400, "invalid_printer_class")
    printer_name = body.get("printer_name") or ""
    if not isinstance(printer_name, str) or len(printer_name) > 128:
        return _error(400, "invalid_printer_name")

    pushed = _push_to_connections(
        event,
        _list_session_connections(session_id),
        {
            "event": "kiosk.pubkey",
            "session_id": session_id,
            "kiosk_id": item.get("paired_kiosk_id", ""),
            "pk_kiosk_b64": body["pk_kiosk_b64"],
            "printer_class": printer_class,
            "printer_name": printer_name,
        },
        session_id=session_id,
        target_role="owner",
    )
    return _json_response(200, {"event": "kiosk.pubkey", "pushed": pushed})


def _handle_approve(
    event: Mapping[str, Any], connection_id: str, conn: Mapping[str, Any], body: Mapping[str, Any]
) -> Dict[str, Any]:
    item = _owner_session(conn, body)
    if item is None:
        return _error(403, "session_owner_required")
    session_id = item["session_id"]
    pushed = _push_to_connections(
        event,
        _list_session_connections(session_id),
        {"event": "session.approved", "session_id": session_id},
        session_id=session_id,
        target_role="kiosk",
        exclude_connection_id=connection_id,
    )
    return _json_response(200, {"event": "session.approved", "pushed": pushed})


def _handle_key_relay(
    event: Mapping[str, Any], connection_id: str, conn: Mapping[str, Any], body: Mapping[str, Any]
) -> Dict[str, Any]:
    # SECURITY INVARIANT: relay key material strictly in memory via API Gateway
    # WebSocket push. Never write wrapped_key_b64 to DynamoDB or S3.
    item = _owner_session(conn, body)
    if item is None:
        return _error(403, "session_owner_required")
    session_id = item["session_id"]
    now = int(time.time())
    if (
        _is_session_gone(item, now)
        or item.get("owner_approved") is not True
        or item.get("status") not in ("APPROVED", "CONSUMED")
    ):
        return _error(409, "session_not_approved")
    kiosk_conn = item.get("paired_connection_id")
    if not kiosk_conn:
        return _error(409, "no_paired_kiosk")

    blob = _b64_decode(body.get("wrapped_key_b64"))
    if blob is None or len(blob) != KWRAP_BLOB_LEN or blob[0] != KWRAP_VERSION:
        return _error(400, "wrapped_key_b64_must_be_kwrap_v1")

    pushed = _push_to_connections(
        event,
        _list_session_connections(session_id),
        {
            "event": "key.relayed",
            "session_id": session_id,
            "wrapped_key_b64": body["wrapped_key_b64"],
        },
        session_id=session_id,
        target_role="kiosk",
        only_connection_id=kiosk_conn,
    )
    return _json_response(200, {"event": "key.relayed", "pushed": pushed})


def _handle_wipe_attestation(
    event: Mapping[str, Any], connection_id: str, conn: Mapping[str, Any], body: Mapping[str, Any]
) -> Dict[str, Any]:
    item = _paired_kiosk_session(connection_id, conn)
    if item is None:
        return _error(403, "paired_kiosk_required")
    session_id = item["session_id"]

    try:
        wiped_bytes = int(body.get("wiped_bytes") or 0)
    except (TypeError, ValueError):
        return _error(400, "invalid_wiped_bytes")
    verified_zero = body.get("verified_zero") is True
    key_pinned = body.get("key_pinned") is True
    buffer_pinned = body.get("buffer_pinned") is True
    kiosk_id = item.get("paired_kiosk_id", "")
    now = int(time.time())

    # edge_attested = what the (untrusted) kiosk binary reports. Never presented as
    # cloud-proven. The plaintext SHA-256 is relayed to the owner but NOT stored,
    # so AWS cannot later confirm which document was printed.
    edge_attested = {
        "kiosk_id": kiosk_id,
        "kiosk_wipe_reported": verified_zero,
        "key_pinned": key_pinned,
        "buffer_pinned": buffer_pinned,
        "wiped_bytes": wiped_bytes,
        "attested_at": now,
    }
    try:
        _get_table().update_item(
            Key={"pk": f"SESSION#{session_id}", "sk": "META"},
            UpdateExpression="SET #status = :wiped, edge_attested = :ea",
            ConditionExpression="attribute_exists(pk) AND #status IN (:approved, :consumed, :wiped)",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":wiped": "WIPED",
                ":approved": "APPROVED",
                ":consumed": "CONSUMED",
                ":ea": edge_attested,
            },
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return _error(409, "session_not_printable")
        raise

    pushed = _push_to_connections(
        event,
        _list_session_connections(session_id),
        {
            "event": "wipe.attested",
            "session_id": session_id,
            "kiosk_id": kiosk_id,
            "wiped_bytes": wiped_bytes,
            "verified_zero": verified_zero,
            "key_pinned": key_pinned,
            "buffer_pinned": buffer_pinned,
            "sha256_hex": str(body.get("sha256_hex") or ""),
        },
        session_id=session_id,
        target_role="owner",
    )
    return _json_response(200, {"event": "wipe.attested", "pushed": pushed})


_ACTION_HANDLERS = {
    "pair": _handle_pair,
    "kiosk-pubkey": _handle_kiosk_pubkey,
    "approve": _handle_approve,
    "key-relay": _handle_key_relay,
    "wipe-attestation": _handle_wipe_attestation,
}


def lambda_handler(event: Mapping[str, Any], _context: Any) -> Dict[str, Any]:
    """Entry point for API Gateway WebSocket API v2 routes."""
    req_ctx = event.get("requestContext") or {}
    route_key = req_ctx.get("routeKey") or ""
    connection_id = req_ctx.get("connectionId") or ""

    if route_key == "$connect":
        return _handle_connect(event, connection_id)
    if route_key == "$disconnect":
        return _handle_disconnect(connection_id)

    body = _parse_body(event)
    action = body.get("action") or route_key
    handler = _ACTION_HANDLERS.get(action)
    if handler is None:
        return _error(400, f"unsupported_action: {action}")

    conn = _get_connection(connection_id)
    if not conn:
        return _error(403, "unknown_connection")
    return handler(event, connection_id, conn, body)
