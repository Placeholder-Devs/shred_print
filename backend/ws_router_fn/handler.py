"""ZeroTrace WebSocket Router Lambda handler (WsRouterFn)."""

import json
import os
import time
from typing import Any, Dict, List, Mapping, Optional

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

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
) -> int:
    mgmt = _get_mgmt_client(event)
    data = json.dumps(payload).encode("utf-8")

    # Filter by role when matching connections exist; fall back to non-sender peers
    # if connections were registered without an explicit role.
    candidates = [
        c
        for c in connections
        if c.get("connection_id")
        and (exclude_connection_id is None or c["connection_id"] != exclude_connection_id)
    ]
    if target_role:
        role_matches = [c for c in candidates if c.get("role") == target_role]
        if role_matches:
            candidates = role_matches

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


def _handle_connect(event: Mapping[str, Any], connection_id: str) -> Dict[str, Any]:
    params = event.get("queryStringParameters") or {}
    session_id = (params.get("session_id") or "").strip()
    role = (params.get("role") or "").strip()
    user_id = (params.get("user_id") or "").strip()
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
    return _json_response(200, {"status": "connected", "connection_id": connection_id})


def _handle_disconnect(connection_id: str) -> Dict[str, Any]:
    table = _get_table()
    conn_resp = table.get_item(Key={"pk": f"CONN#{connection_id}", "sk": "META"})
    conn_item = conn_resp.get("Item") or {}
    session_id = conn_item.get("session_id") or None
    _cleanup_stale_connection(connection_id, session_id)
    return _json_response(200, {"status": "disconnected", "connection_id": connection_id})


def _handle_pair(
    event: Mapping[str, Any], connection_id: str, body: Mapping[str, Any]
) -> Dict[str, Any]:
    session_id = str(body.get("session_id") or "").strip()
    kiosk_id = str(body.get("kiosk_id") or "").strip()
    if not session_id:
        return _json_response(400, {"error": "session_id_required"})

    table = _get_table()
    existing = (
        table.get_item(Key={"pk": f"CONN#{connection_id}", "sk": "META"}).get("Item")
        or {}
    )
    role = existing.get("role") or ("kiosk" if kiosk_id else "")
    user_id = existing.get("user_id") or kiosk_id
    ttl = int(time.time()) + 3600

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
    table.put_item(
        Item={
            "pk": f"SESSION#{session_id}",
            "sk": f"CONN#{connection_id}",
            "connection_id": connection_id,
            "role": role,
            "ttl": ttl,
        }
    )

    connections = _list_session_connections(session_id)
    pushed = _push_to_connections(
        event,
        connections,
        {
            "event": "session.paired",
            "session_id": session_id,
            "kiosk_id": kiosk_id,
        },
        session_id=session_id,
    )
    return _json_response(200, {"event": "session.paired", "pushed": pushed})


def _handle_approve(
    event: Mapping[str, Any], connection_id: str, body: Mapping[str, Any]
) -> Dict[str, Any]:
    session_id = str(body.get("session_id") or "").strip()
    if not session_id:
        return _json_response(400, {"error": "session_id_required"})

    connections = _list_session_connections(session_id)
    pushed = _push_to_connections(
        event,
        connections,
        {"event": "session.approved", "session_id": session_id},
        session_id=session_id,
        target_role="kiosk",
        exclude_connection_id=connection_id,
    )
    return _json_response(200, {"event": "session.approved", "pushed": pushed})


def _handle_key_relay(
    event: Mapping[str, Any], connection_id: str, body: Mapping[str, Any]
) -> Dict[str, Any]:
    # SECURITY INVARIANT: Relay key material strictly in-memory via API Gateway
    # WebSocket push. Never write wrapped_key_b64 or nonce_hex to DynamoDB or S3.
    session_id = str(body.get("session_id") or "").strip()
    wrapped_key_b64 = body.get("wrapped_key_b64")
    nonce_hex = body.get("nonce_hex")
    if not session_id or not wrapped_key_b64 or not nonce_hex:
        return _json_response(
            400, {"error": "session_id, wrapped_key_b64, and nonce_hex are required"}
        )

    connections = _list_session_connections(session_id)
    pushed = _push_to_connections(
        event,
        connections,
        {
            "event": "key.relayed",
            "session_id": session_id,
            "wrapped_key_b64": wrapped_key_b64,
            "nonce_hex": nonce_hex,
        },
        session_id=session_id,
        target_role="kiosk",
        exclude_connection_id=connection_id,
    )
    return _json_response(200, {"event": "key.relayed", "pushed": pushed})


def _handle_wipe_attestation(
    event: Mapping[str, Any], connection_id: str, body: Mapping[str, Any]
) -> Dict[str, Any]:
    session_id = str(body.get("session_id") or "").strip()
    kiosk_id = str(body.get("kiosk_id") or "").strip()
    wiped_bytes = int(body.get("wiped_bytes") or 0)
    verified_zero = bool(body.get("verified_zero"))
    sha256_hex = str(body.get("sha256_hex") or "")
    if not session_id:
        return _json_response(400, {"error": "session_id_required"})

    now = int(time.time())
    table = _get_table()
    try:
        table.update_item(
            Key={"pk": f"SESSION#{session_id}", "sk": "META"},
            UpdateExpression=(
                "SET #status = :wiped, wiped_bytes = :wb, "
                "verified_zero = :vz, sha256_hex = :sha, wiped_at = :now"
            ),
            ConditionExpression="attribute_exists(pk)",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":wiped": "WIPED",
                ":wb": wiped_bytes,
                ":vz": verified_zero,
                ":sha": sha256_hex,
                ":now": now,
            },
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            raise

    connections = _list_session_connections(session_id)
    pushed = _push_to_connections(
        event,
        connections,
        {
            "event": "wipe.attested",
            "session_id": session_id,
            "kiosk_id": kiosk_id,
            "wiped_bytes": wiped_bytes,
            "verified_zero": verified_zero,
            "sha256_hex": sha256_hex,
        },
        session_id=session_id,
        target_role="owner",
        exclude_connection_id=connection_id,
    )
    return _json_response(200, {"event": "wipe.attested", "pushed": pushed})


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

    if action == "pair":
        return _handle_pair(event, connection_id, body)
    if action == "approve":
        return _handle_approve(event, connection_id, body)
    if action == "key-relay":
        return _handle_key_relay(event, connection_id, body)
    if action == "wipe-attestation":
        return _handle_wipe_attestation(event, connection_id, body)

    return _json_response(400, {"error": f"unsupported_action: {action}"})
