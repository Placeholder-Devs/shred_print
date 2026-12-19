"""ZeroTrace HTTP API Lambda handler (ApiFn)."""

import base64
import json
import os
import re
import secrets
import time
import uuid
from typing import Any, Dict, Mapping, Optional, Tuple

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from api_fn import authz, kiosks, location, receipts
from api_fn.auth import extract_caller_id
import shredprint_metrics

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

_APPROVE_PATH_RE = re.compile(r"^/v1/sessions/([^/]+)/approve$")
_DENY_PATH_RE = re.compile(r"^/v1/sessions/([^/]+)/deny$")
_RECEIPT_PATH_RE = re.compile(r"^/v1/sessions/([^/]+)/receipt$")
_LOCATION_PATH_RE = re.compile(r"^/v1/sessions/([^/]+)/location$")
_KIOSK_GEOFENCE_PATH_RE = re.compile(r"^/v1/kiosks/([^/]+)/geofence$")
_SESSION_GEOFENCE_PATH_RE = re.compile(r"^/v1/sessions/([^/]+)/geofence$")

_DDB_RESOURCE = None
_DDB_CLIENT = None
_S3_CLIENT = None


def _get_table():
    global _DDB_RESOURCE
    if _DDB_RESOURCE is None:
        _DDB_RESOURCE = boto3.resource("dynamodb")
    return _DDB_RESOURCE.Table(os.environ["TABLE_NAME"])


def _get_ddb_client():
    global _DDB_CLIENT
    if _DDB_CLIENT is None:
        _DDB_CLIENT = boto3.client("dynamodb")
    return _DDB_CLIENT


def _get_s3_client():
    global _S3_CLIENT
    if _S3_CLIENT is None:
        # Presigned URLs must use the regional virtual-hosted endpoint
        # (<bucket>.s3.<region>.amazonaws.com). The default global endpoint
        # 307-redirects for new non-us-east-1 buckets, which breaks the SigV4
        # signature (SignatureDoesNotMatch on PUT).
        _S3_CLIENT = boto3.client(
            "s3",
            config=Config(signature_version="s3v4", s3={"addressing_style": "virtual"}),
        )
    return _S3_CLIENT


def _json_response(status_code: int, payload: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(payload),
    }


def _error_response(status_code: int, code: str, message: str) -> Dict[str, Any]:
    return _json_response(status_code, {"error": code, "message": message})


def _is_safe_segment(value: Any) -> bool:
    return (
        isinstance(value, str)
        and value not in (".", "..")
        and bool(_SAFE_SEGMENT_RE.match(value))
    )


def _parse_json_body(event: Mapping[str, Any]) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    raw_body = event.get("body")
    if raw_body is None or raw_body == "":
        return {}, None
    if event.get("isBase64Encoded"):
        try:
            raw_body = base64.b64decode(raw_body).decode("utf-8")
        except Exception:
            return None, _error_response(400, "invalid_body", "Invalid base64 request body")
    if isinstance(raw_body, dict):
        return raw_body, None
    try:
        parsed = json.loads(raw_body)
    except (TypeError, json.JSONDecodeError):
        return None, _error_response(400, "invalid_json", "Request body must be valid JSON")
    if not isinstance(parsed, dict):
        return None, _error_response(400, "invalid_json", "Request body must be a JSON object")
    return parsed, None


def _generate_release_code() -> str:
    return "ZT" + "".join(secrets.choice(_CODE_ALPHABET) for _ in range(6))


def _handle_health() -> Dict[str, Any]:
    return _json_response(200, {"status": "ok", "service": "zerotrace-api"})


def _presign_object(
    key: str,
    operation: str,
    content_type: str,
    expires_in: int,
) -> Dict[str, Any]:
    s3 = _get_s3_client()
    bucket = os.environ["BUCKET_NAME"]
    if operation == "PUT":
        url = s3.generate_presigned_url(
            ClientMethod="put_object",
            Params={"Bucket": bucket, "Key": key, "ContentType": content_type},
            ExpiresIn=expires_in,
        )
    else:
        url = s3.generate_presigned_url(
            ClientMethod="get_object",
            Params={"Bucket": bucket, "Key": key},
            ExpiresIn=expires_in,
        )
    return _json_response(
        200,
        {
            "url": url,
            "key": key,
            "operation": operation,
            "expires_in": expires_in,
        },
    )


def _is_cloud_vault_enabled() -> bool:
    """[OPTIONAL] encrypted S3 vault/ backup is opt-in; default is Phone-Only Vault."""
    return os.environ.get("ENABLE_CLOUD_VAULT", "").strip().lower() == "true"


def _default_print_ttl() -> int:
    """Session TTL used when the client omits ttl_seconds (CDK context printTtlSec)."""
    try:
        return int(os.environ.get("DEFAULT_PRINT_TTL_SEC", "60"))
    except ValueError:
        return 60


def _handle_presign_vault(body: Mapping[str, Any], caller_id: str) -> Dict[str, Any]:
    if not _is_cloud_vault_enabled():
        return _error_response(
            404,
            "cloud_vault_disabled",
            "Cloud vault backup is disabled (Phone-Only Vault default)",
        )
    user_id = body.get("user_id")
    doc_id = body.get("doc_id")
    operation = str(body.get("operation") or "").upper()
    content_type = str(body.get("content_type") or "application/octet-stream")

    if not _is_safe_segment(user_id) or not _is_safe_segment(doc_id):
        return _error_response(400, "invalid_request", "Valid user_id and doc_id are required")
    if operation not in ("PUT", "GET"):
        return _error_response(400, "invalid_operation", "operation must be PUT or GET")
    if caller_id != user_id:
        return _error_response(403, "forbidden", "Caller cannot presign another user's vault object")

    expires_in = int(os.environ.get("PRESIGN_VAULT_TTL", "300"))
    key = f"vault/{user_id}/{doc_id}.zt"
    return _presign_object(key, operation, content_type, expires_in)


def _handle_presign_ephemeral(body: Mapping[str, Any], caller_id: str) -> Dict[str, Any]:
    """Owner-only presigned PUT for a session's single ephemeral ciphertext.

    Downloads are never presigned here: the only way to GET an ephemeral object is
    the single-use /v1/sessions/pickup path. The uploaded key is recorded on the
    session server-side so clients cannot point a session at someone else's object.
    """
    session_id = body.get("session_id")
    job_id = body.get("job_id")
    operation = str(body.get("operation") or "PUT").upper()
    content_type = str(body.get("content_type") or "application/octet-stream")

    if not _is_safe_segment(session_id) or not _is_safe_segment(job_id):
        return _error_response(400, "invalid_request", "Valid session_id and job_id are required")
    if operation == "GET":
        return _error_response(
            403,
            "use_pickup",
            "Ephemeral objects can only be downloaded via /v1/sessions/pickup",
        )
    if operation != "PUT":
        return _error_response(400, "invalid_operation", "operation must be PUT")

    item = _get_session_meta(session_id)
    if not item:
        return _error_response(404, "not_found", "Session not found")
    if item["owner_id"] != caller_id:
        return _error_response(403, "forbidden", "Only the session owner may upload its print job")

    now = int(time.time())
    if _is_session_gone(item, now) or item.get("status") != "PENDING":
        return _error_response(410, "session_gone", "Session no longer accepts uploads")

    key = f"ephemeral/{session_id}/{job_id}.zt"
    try:
        _get_table().update_item(
            Key={"pk": f"SESSION#{session_id}", "sk": "META"},
            UpdateExpression="SET ephemeral_key = :key",
            ConditionExpression=(
                "attribute_exists(pk) AND owner_id = :owner_id AND "
                "#status = :pending AND expires_at > :now"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":key": key,
                ":owner_id": caller_id,
                ":pending": "PENDING",
                ":now": now,
            },
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return _error_response(410, "session_gone", "Session no longer accepts uploads")
        raise

    # Never let the upload URL outlive the session: the shredder deletes this prefix
    # shortly after expires_at, and a later upload would sit in S3 with no shred.
    max_put_ttl = int(os.environ.get("PRESIGN_EPHEMERAL_PUT_TTL", "120"))
    expires_in = max(1, min(max_put_ttl, int(item["expires_at"]) - now))
    return _presign_object(key, "PUT", content_type, expires_in)


def _handle_create_session(body: Mapping[str, Any], caller_id: str) -> Dict[str, Any]:
    owner_id = body.get("owner_id") or caller_id
    if not _is_safe_segment(owner_id):
        return _error_response(400, "invalid_request", "Valid owner_id is required")
    if owner_id != caller_id:
        return _error_response(403, "forbidden", "owner_id must match authenticated caller")

    doc_key = body.get("doc_key") or ""
    if doc_key and (not isinstance(doc_key, str) or not doc_key.startswith(f"vault/{owner_id}/")):
        return _error_response(400, "invalid_doc_key", "doc_key must belong to owner's vault/ prefix")
    if body.get("ephemeral_key"):
        return _error_response(
            400,
            "invalid_ephemeral_key",
            "ephemeral_key is assigned by POST /v1/presign/ephemeral after the session exists",
        )
    ephemeral_key = ""

    try:
        ttl_seconds = int(body.get("ttl_seconds") or _default_print_ttl())
        max_attempts = int(body.get("max_attempts", 5))
    except (TypeError, ValueError):
        return _error_response(400, "invalid_request", "ttl_seconds and max_attempts must be integers")

    if not (1 <= ttl_seconds <= 3600):
        return _error_response(400, "invalid_ttl", "ttl_seconds must be between 1 and 3600")
    if not (1 <= max_attempts <= 20):
        return _error_response(400, "invalid_max_attempts", "max_attempts must be between 1 and 20")

    allowed_kiosk_id = body.get("kiosk_id")
    if allowed_kiosk_id is not None and not _is_safe_segment(allowed_kiosk_id):
        return _error_response(400, "invalid_kiosk_id", "Invalid kiosk_id")

    session_id = str(uuid.uuid4())
    now = int(time.time())
    expires_at = now + ttl_seconds
    table = _get_table()
    ddb_client = _get_ddb_client()

    for _ in range(3):
        code = _generate_release_code()
        session_item: Dict[str, Any] = {
            "pk": {"S": f"SESSION#{session_id}"},
            "sk": {"S": "META"},
            "GSI1PK": {"S": f"CODE#{code}"},
            "GSI1SK": {"S": f"SESSION#{session_id}"},
            "session_id": {"S": session_id},
            "code": {"S": code},
            "owner_id": {"S": owner_id},
            "doc_key": {"S": doc_key},
            "ephemeral_key": {"S": ephemeral_key},
            "status": {"S": "PENDING"},
            "owner_approved": {"BOOL": False},
            "max_prints": {"N": "1"},
            "print_count": {"N": "0"},
            "failed_attempts": {"N": "0"},
            "max_attempts": {"N": str(max_attempts)},
            "expires_at": {"N": str(expires_at)},
            "ttl": {"N": str(expires_at)},
        }
        if allowed_kiosk_id:
            session_item["allowed_kiosk_id"] = {"S": allowed_kiosk_id}

        code_item = {
            "pk": {"S": f"CODE#{code}"},
            "sk": {"S": "SESSION"},
            "session_id": {"S": session_id},
            "expires_at": {"N": str(expires_at)},
            "ttl": {"N": str(expires_at)},
        }

        try:
            ddb_client.transact_write_items(
                TransactItems=[
                    {
                        "Put": {
                            "TableName": table.name,
                            "Item": session_item,
                            "ConditionExpression": "attribute_not_exists(pk)",
                        }
                    },
                    {
                        "Put": {
                            "TableName": table.name,
                            "Item": code_item,
                            "ConditionExpression": "attribute_not_exists(pk)",
                        }
                    },
                ]
            )
            return _json_response(
                201,
                {
                    "session_id": session_id,
                    "code": code,
                    "status": "PENDING",
                    "max_prints": 1,
                    "remaining_prints": 1,
                    "expires_at": expires_at,
                },
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "TransactionCanceledException":
                continue
            raise

    return _error_response(500, "code_generation_failed", "Could not allocate unique release code")


def _get_session_meta(session_id: str) -> Optional[Dict[str, Any]]:
    table = _get_table()
    resp = table.get_item(
        Key={"pk": f"SESSION#{session_id}", "sk": "META"},
        ConsistentRead=True,
    )
    return resp.get("Item")


def _is_session_gone(item: Mapping[str, Any], now: int) -> bool:
    if now >= int(item["expires_at"]):
        return True
    if int(item["print_count"]) >= int(item["max_prints"]):
        return True
    if item.get("status") in ("DENIED", "CONSUMED", "WIPED", "EXPIRED"):
        return True
    return False


def _handle_approve_session(
    session_id: str, body: Mapping[str, Any], caller_id: str
) -> Dict[str, Any]:
    if not _is_safe_segment(session_id):
        return _error_response(400, "invalid_session_id", "Invalid session_id")

    item = _get_session_meta(session_id)
    if not item:
        return _error_response(404, "not_found", "Session not found")

    body_owner = body.get("owner_id")
    if caller_id != item["owner_id"] or (body_owner is not None and body_owner != item["owner_id"]):
        return _error_response(403, "forbidden", "Only the session owner may approve")

    now = int(time.time())
    if _is_session_gone(item, now):
        return _error_response(410, "session_gone", "Session is expired, denied, or already consumed")

    ephemeral_key = body.get("ephemeral_key")
    if ephemeral_key is not None:
        if not isinstance(ephemeral_key, str) or not ephemeral_key.startswith(
            f"ephemeral/{session_id}/"
        ):
            return _error_response(
                400,
                "invalid_ephemeral_key",
                "ephemeral_key must be under this session's ephemeral/<session_id>/ prefix",
            )

    update_expr = "SET owner_approved = :true, #status = :approved"
    expr_values: Dict[str, Any] = {
        ":true": True,
        ":approved": "APPROVED",
        ":pending": "PENDING",
        ":owner_id": item["owner_id"],
        ":now": now,
    }
    if ephemeral_key:
        update_expr += ", ephemeral_key = :eph_key"
        expr_values[":eph_key"] = ephemeral_key

    try:
        _get_table().update_item(
            Key={"pk": f"SESSION#{session_id}", "sk": "META"},
            UpdateExpression=update_expr,
            ConditionExpression=(
                "attribute_exists(pk) AND owner_id = :owner_id AND "
                "expires_at > :now AND print_count < max_prints AND "
                "(#status = :pending OR #status = :approved)"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues=expr_values,
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return _error_response(410, "session_gone", "Session is no longer approvable")
        raise

    return _json_response(
        200,
        {
            "session_id": session_id,
            "status": "APPROVED",
            "owner_approved": True,
        },
    )


def _handle_deny_session(
    session_id: str, body: Mapping[str, Any], caller_id: str
) -> Dict[str, Any]:
    if not _is_safe_segment(session_id):
        return _error_response(400, "invalid_session_id", "Invalid session_id")

    item = _get_session_meta(session_id)
    if not item:
        return _error_response(404, "not_found", "Session not found")

    body_owner = body.get("owner_id")
    if caller_id != item["owner_id"] or (body_owner is not None and body_owner != item["owner_id"]):
        return _error_response(403, "forbidden", "Only the session owner may deny")

    now = int(time.time())
    if now >= int(item["expires_at"]) or int(item["print_count"]) >= int(item["max_prints"]) or item.get("status") in ("CONSUMED", "WIPED"):
        return _error_response(410, "session_gone", "Session is expired or already consumed")

    try:
        _get_table().update_item(
            Key={"pk": f"SESSION#{session_id}", "sk": "META"},
            UpdateExpression="SET owner_approved = :false, #status = :denied",
            ConditionExpression=(
                "attribute_exists(pk) AND owner_id = :owner_id AND "
                "expires_at > :now AND print_count < max_prints AND "
                "NOT (#status IN (:consumed, :wiped))"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":false": False,
                ":denied": "DENIED",
                ":consumed": "CONSUMED",
                ":wiped": "WIPED",
                ":owner_id": item["owner_id"],
                ":now": now,
            },
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return _error_response(410, "session_gone", "Session is expired or already consumed")
        raise

    return _json_response(
        200,
        {
            "session_id": session_id,
            "status": "DENIED",
            "owner_approved": False,
        },
    )


def _increment_failed_attempts(session_id: str) -> None:
    try:
        _get_table().update_item(
            Key={"pk": f"SESSION#{session_id}", "sk": "META"},
            UpdateExpression="ADD failed_attempts :one",
            ConditionExpression="attribute_exists(pk) AND failed_attempts < max_attempts",
            ExpressionAttributeValues={":one": 1},
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            raise


def _handle_pickup_session(body: Mapping[str, Any], caller_id: str) -> Dict[str, Any]:
    raw_code = body.get("code")
    kiosk_id = body.get("kiosk_id") or caller_id
    if not isinstance(raw_code, str) or not raw_code.strip():
        return _error_response(400, "invalid_code", "Release code is required")
    if not _is_safe_segment(kiosk_id):
        return _error_response(400, "invalid_kiosk_id", "Valid kiosk_id is required")
    # A kiosk can only pick up as itself (kiosk_id = authenticated caller, the
    # same identity it paired with over the WebSocket).
    if kiosk_id != caller_id:
        return _error_response(403, "wrong_identity", "kiosk_id must be the authenticated caller")

    code = raw_code.strip().upper()
    table = _get_table()
    code_resp = table.get_item(
        Key={"pk": f"CODE#{code}", "sk": "SESSION"},
        ConsistentRead=True,
    )
    code_item = code_resp.get("Item")
    if not code_item:
        return _error_response(404, "unknown_code", "Unknown release code")

    session_id = code_item["session_id"]
    item = _get_session_meta(session_id)
    if not item:
        return _error_response(404, "unknown_code", "Session not found")

    now = int(time.time())

    # 410 Gone checks: TTL expired, denied, or max_prints exhausted.
    if _is_session_gone(item, now):
        return _error_response(
            410,
            "session_gone",
            "Code/session expired, denied, or already consumed",
        )

    # 403 Forbidden checks: lockout, wrong identity, or unapproved.
    if int(item["failed_attempts"]) >= int(item["max_attempts"]):
        return _error_response(403, "attempt_lockout", "Maximum pickup attempts reached")

    if item.get("allowed_kiosk_id") and item["allowed_kiosk_id"] != kiosk_id:
        _increment_failed_attempts(session_id)
        return _error_response(403, "wrong_identity", "Kiosk identity does not match session")

    # Once a kiosk has paired over the WebSocket, only that kiosk may consume the
    # single print (stops another code-holder racing to burn it).
    if item.get("paired_kiosk_id") and item["paired_kiosk_id"] != kiosk_id:
        _increment_failed_attempts(session_id)
        return _error_response(403, "wrong_identity", "Session is paired with a different kiosk")

    if item.get("owner_approved") is not True:
        _increment_failed_attempts(session_id)
        return _error_response(403, "not_approved", "Owner approval is required before pickup")

    ephemeral_key = item.get("ephemeral_key") or ""
    if not ephemeral_key.startswith("ephemeral/"):
        return _error_response(403, "missing_ephemeral_key", "Ephemeral object not ready for pickup")

    # Cedar (Verified Permissions) must ALLOW before the single print is consumed; see authz.py.
    if (denied := authz.authorize_pickup(session_id, kiosk_id, item, now)) is not None:
        shredprint_metrics.emit("CedarDenied", reason=json.loads(denied["body"]).get("error"))
        return denied

    # Atomic single-use consume: only ONE concurrent caller can satisfy print_count < max_prints.
    try:
        table.update_item(
            Key={"pk": f"SESSION#{session_id}", "sk": "META"},
            UpdateExpression=(
                "SET print_count = print_count + :one, "
                "#status = :consumed, "
                "picked_up_by = :kiosk_id, "
                "picked_up_at = :now"
            ),
            ConditionExpression=(
                "attribute_exists(pk) AND "
                "owner_approved = :true AND "
                "print_count < max_prints AND "
                "max_prints = :one AND "
                "failed_attempts < max_attempts AND "
                "expires_at > :now AND "
                "#status = :approved"
            ),
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":one": 1,
                ":consumed": "CONSUMED",
                ":approved": "APPROVED",
                ":true": True,
                ":now": now,
                ":kiosk_id": kiosk_id,
            },
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            latest = _get_session_meta(session_id)
            if latest and _is_session_gone(latest, int(time.time())):
                return _error_response(
                    410,
                    "session_gone",
                    "Code/session expired, denied, or already consumed",
                )
            return _error_response(403, "policy_deny", "Session cannot be picked up")
        raise

    expires_in = int(os.environ.get("PRESIGN_EPHEMERAL_GET_TTL", "60"))
    ephemeral_get_url = _get_s3_client().generate_presigned_url(
        ClientMethod="get_object",
        Params={"Bucket": os.environ["BUCKET_NAME"], "Key": ephemeral_key},
        ExpiresIn=expires_in,
    )

    return _json_response(
        200,
        {
            "session_id": session_id,
            "ephemeral_key": ephemeral_key,
            "ephemeral_get_url": ephemeral_get_url,
            "expires_in": expires_in,
        },
    )


def _extract_method_and_path(event: Mapping[str, Any]) -> Tuple[str, str]:
    req_ctx = event.get("requestContext") or {}
    http_info = req_ctx.get("http") or {}
    method = (http_info.get("method") or event.get("httpMethod") or "").upper()
    path = event.get("rawPath") or http_info.get("path") or event.get("path") or ""
    return method, path


def lambda_handler(event: Mapping[str, Any], _context: Any) -> Dict[str, Any]:
    """Entry point for API Gateway HTTP API v2 requests."""
    method, path = _extract_method_and_path(event)

    if method == "GET" and path == "/health":
        return _handle_health()

    caller_id = extract_caller_id(event)
    if not caller_id:
        return _error_response(401, "unauthorized", "Valid authentication is required")

    body, parse_err = _parse_json_body(event)
    if parse_err is not None or body is None:
        return parse_err  # type: ignore[return-value]

    if path == "/v1/kiosks/me":
        if method == "GET":
            return kiosks.handle_get_shop(caller_id, _get_table, _is_safe_segment)
        if method == "POST":
            return kiosks.handle_register_shop(body, caller_id, _get_table, _is_safe_segment)

    if method == "GET":
        path_params = event.get("pathParameters") or {}
        if path == "/v1/receipts/public-key":
            return receipts.handle_get_public_key()
        receipt_match = _RECEIPT_PATH_RE.match(path)
        if receipt_match:
            session_id = path_params.get("session_id") or receipt_match.group(1)
            return receipts.handle_get_receipt(session_id, caller_id, _get_session_meta, _is_safe_segment)
        kiosk_geofence_match = _KIOSK_GEOFENCE_PATH_RE.match(path)
        if kiosk_geofence_match:
            kiosk_id = path_params.get("kiosk_id") or kiosk_geofence_match.group(1)
            return location.handle_get_kiosk_geofence(kiosk_id, _is_safe_segment)
        session_geofence_match = _SESSION_GEOFENCE_PATH_RE.match(path)
        if session_geofence_match:
            session_id = path_params.get("session_id") or session_geofence_match.group(1)
            return location.handle_get_session_geofence(session_id, caller_id, _get_session_meta, _is_safe_segment)

    if method == "POST":
        if path == "/v1/presign/vault":
            return _handle_presign_vault(body, caller_id)
        if path == "/v1/presign/ephemeral":
            return _handle_presign_ephemeral(body, caller_id)
        if path == "/v1/sessions":
            return _handle_create_session(body, caller_id)
        if path == "/v1/sessions/pickup":
            return _handle_pickup_session(body, caller_id)

        path_params = event.get("pathParameters") or {}
        approve_match = _APPROVE_PATH_RE.match(path)
        if approve_match:
            session_id = path_params.get("session_id") or approve_match.group(1)
            return _handle_approve_session(session_id, body, caller_id)

        deny_match = _DENY_PATH_RE.match(path)
        if deny_match:
            session_id = path_params.get("session_id") or deny_match.group(1)
            return _handle_deny_session(session_id, body, caller_id)

        location_match = _LOCATION_PATH_RE.match(path)
        if location_match:
            session_id = path_params.get("session_id") or location_match.group(1)
            return location.handle_location_check(session_id, body, caller_id, _get_session_meta, _is_safe_segment)

    return _error_response(404, "not_found", f"Route not found: {method} {path}")
