"""Shred Print shredder Lambda (ShredderFn), driven by the per-session Step Functions workflow.

Workflow (one execution per print session, started by ApiFn on POST /v1/sessions):

    RegisterShredToken  (this Lambda, action=register_token, .waitForTaskToken)
        stores the Step Functions task token on SESSION#<id>/META, then the
        workflow waits for ONE of:
          - "PRINTED": WsRouterFn sends it on the kiosk's wipe-attestation
          - "DENIED":  ApiFn sends it on POST /v1/sessions/{id}/deny
          - timeout:   TTL + grace seconds pass with no signal ("TIMEOUT")
    Shred               (this Lambda, action=shred) on every path.

The shred is idempotent: running it again (Step Functions retry, a late signal,
a manual re-run) deletes nothing new and still reports success. It never reads
or logs object contents, keys, or the task token.
"""

import os
import re
import time
from typing import Any, Dict, List, Mapping

import boto3
from botocore.exceptions import ClientError

import shredprint_metrics
from shredder_fn import receipt as receipt_mod

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
VALID_REASONS = ("PRINTED", "DENIED", "TIMEOUT")
# Sessions still in these states can no longer be picked up once shredded.
_EXPIRABLE_STATUSES = ("PENDING", "APPROVED")
# Any of these means Cedar/the pickup path will refuse the session from now on.
_REVOKED_STATUSES = ("WIPED", "DENIED", "EXPIRED", "CONSUMED")

# The hourly sweep only touches a session's ephemeral/ objects this long after
# it expired (its own workflow shreds at expiry + 15 s), or when the session
# item no longer exists. So it can never race a live session.
DEFAULT_SWEEP_AFTER_EXPIRY_SEC = 900
_SWEEP_MAX_PREFIXES = 1000

# After the shred, keep the session item (and its receipt) this long so the
# owner can still fetch the receipt; the item's original ttl is its expiry.
DEFAULT_RECEIPT_RETENTION_SEC = 7 * 24 * 3600

_DDB_RESOURCE = None
_S3_CLIENT = None
_KMS_CLIENT = None


class ShredderInputError(ValueError):
    """Raised for malformed workflow input (Step Functions will not retry it)."""


def _get_table():
    global _DDB_RESOURCE
    if _DDB_RESOURCE is None:
        _DDB_RESOURCE = boto3.resource("dynamodb")
    return _DDB_RESOURCE.Table(os.environ["TABLE_NAME"])


def _get_s3_client():
    global _S3_CLIENT
    if _S3_CLIENT is None:
        _S3_CLIENT = boto3.client("s3")
    return _S3_CLIENT


def _get_kms_client():
    global _KMS_CLIENT
    if _KMS_CLIENT is None:
        _KMS_CLIENT = boto3.client("kms")
    return _KMS_CLIENT


def _receipt_retention_sec() -> int:
    try:
        return max(0, int(os.environ.get("RECEIPT_RETENTION_SEC", DEFAULT_RECEIPT_RETENTION_SEC)))
    except ValueError:
        return DEFAULT_RECEIPT_RETENTION_SEC


def _store_receipt(table, key: Mapping[str, str], now: int) -> bool:
    """Sign and store the split receipt once. Returns True if a receipt is stored.

    Idempotent: a session that already has a receipt is never re-signed, and
    if_not_exists keeps the first one if two shreds race. Without
    RECEIPT_KEY_ID (local tests/dev) no receipt is made.
    """
    key_id = os.environ.get("RECEIPT_KEY_ID", "").strip()
    if not key_id:
        return False
    item = table.get_item(Key=key, ConsistentRead=True).get("Item")
    if not item or "cloud_proven" not in item:
        return False
    if "receipt" in item:
        return True
    # Errors here (KMS down) fail the task so Step Functions retries the
    # (idempotent) shred; the S3 delete above already happened.
    signed = receipt_mod.sign_receipt(_get_kms_client(), item, key_id)
    table.update_item(
        Key=key,
        UpdateExpression="SET receipt = if_not_exists(receipt, :r), #ttl = :ttl",
        ConditionExpression="attribute_exists(pk)",
        ExpressionAttributeNames={"#ttl": "ttl"},
        ExpressionAttributeValues={":r": signed, ":ttl": now + _receipt_retention_sec()},
    )
    return True


def _session_id(event: Mapping[str, Any]) -> str:
    session_id = event.get("session_id")
    if not isinstance(session_id, str) or session_id in (".", "..") or not _SAFE_SEGMENT_RE.match(session_id):
        raise ShredderInputError("invalid session_id")
    return session_id


def _list_keys(bucket: str, prefix: str) -> List[str]:
    keys: List[str] = []
    paginator = _get_s3_client().get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(obj["Key"] for obj in page.get("Contents", []))
    return keys


def _delete_prefix(bucket: str, prefix: str) -> int:
    """Delete every object under `prefix`. Deleting nothing is a success."""
    keys = _list_keys(bucket, prefix)
    deleted = 0
    for start in range(0, len(keys), 1000):
        batch = keys[start : start + 1000]
        resp = _get_s3_client().delete_objects(
            Bucket=bucket,
            Delete={"Objects": [{"Key": k} for k in batch], "Quiet": True},
        )
        errors = resp.get("Errors") or []
        if errors:
            # Let Step Functions retry; never report a partial delete as done.
            raise RuntimeError(f"S3 refused to delete {len(errors)} object(s)")
        deleted += len(batch)
    return deleted


def _register_token(event: Mapping[str, Any]) -> Dict[str, Any]:
    session_id = _session_id(event)
    token = event.get("task_token")
    if not isinstance(token, str) or not token:
        raise ShredderInputError("task_token is required")
    try:
        _get_table().update_item(
            Key={"pk": f"SESSION#{session_id}", "sk": "META"},
            UpdateExpression="SET shred_task_token = :t",
            ConditionExpression="attribute_exists(pk)",
            ExpressionAttributeValues={":t": token},
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            raise
        # Session already gone (e.g. TTL-deleted): nothing to wait for; the
        # workflow's timeout path still runs the shred.
        return {"session_id": session_id, "registered": False}
    return {"session_id": session_id, "registered": True}


def _shred(event: Mapping[str, Any]) -> Dict[str, Any]:
    session_id = _session_id(event)
    reason = event.get("reason")
    if reason not in VALID_REASONS:
        # Never skip a shred over a bad label: delete anyway, record UNKNOWN.
        reason = "UNKNOWN"

    bucket = os.environ["BUCKET_NAME"]
    prefix = f"ephemeral/{session_id}/"
    objects_deleted = _delete_prefix(bucket, prefix)
    # Prove it: the prefix must now be empty.
    s3_deleted = not _list_keys(bucket, prefix)
    if not s3_deleted:
        raise RuntimeError("ephemeral objects still present after delete")

    now = int(time.time())
    table = _get_table()
    key = {"pk": f"SESSION#{session_id}", "sk": "META"}

    # A session that was never printed or denied can never be picked up again.
    try:
        table.update_item(
            Key=key,
            UpdateExpression="SET #status = :expired",
            ConditionExpression="attribute_exists(pk) AND #status IN (:pending, :approved)",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":expired": "EXPIRED",
                ":pending": _EXPIRABLE_STATUSES[0],
                ":approved": _EXPIRABLE_STATUSES[1],
            },
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            raise

    item = table.get_item(Key=key, ConsistentRead=True).get("Item")
    session_found = item is not None
    cedar_revoked = (not session_found) or (
        item.get("status") in _REVOKED_STATUSES
        or int(item.get("print_count", 0)) >= int(item.get("max_prints", 1))
    )

    if session_found:
        # cloud_proven = what AWS itself did and can vouch for. if_not_exists keeps
        # the FIRST shred's timestamp when the shred is re-run.
        table.update_item(
            Key=key,
            UpdateExpression="SET cloud_proven = if_not_exists(cloud_proven, :cp) REMOVE shred_task_token",
            ConditionExpression="attribute_exists(pk)",
            ExpressionAttributeValues={
                ":cp": {
                    "s3_deleted": s3_deleted,
                    "cedar_revoked": cedar_revoked,
                    "deleted_at": now,
                    "shred_reason": reason,
                    "objects_deleted": objects_deleted,
                }
            },
        )

    receipt_signed = _store_receipt(table, key, now) if session_found else False

    shredprint_metrics.emit("Shredded", reason=reason)
    edge = (item or {}).get("edge_attested") or {}
    if reason == "PRINTED" and "attested_at" in edge:
        # Seconds from the kiosk's wipe attestation to the S3 copy being gone.
        shredprint_metrics.emit("ShredLatency", max(0, now - int(edge["attested_at"])), unit="Seconds")

    return {
        "session_id": session_id,
        "reason": reason,
        "s3_deleted": s3_deleted,
        "cedar_revoked": cedar_revoked,
        "objects_deleted": objects_deleted,
        "session_found": session_found,
        "receipt_signed": receipt_signed,
    }


def _sweep_after_expiry_sec() -> int:
    try:
        return max(60, int(os.environ.get("SWEEP_AFTER_EXPIRY_SEC", DEFAULT_SWEEP_AFTER_EXPIRY_SEC)))
    except ValueError:
        return DEFAULT_SWEEP_AFTER_EXPIRY_SEC


def _session_prefixes(bucket: str) -> List[str]:
    """Session IDs that still have objects under ephemeral/."""
    ids: List[str] = []
    paginator = _get_s3_client().get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix="ephemeral/", Delimiter="/"):
        for cp in page.get("CommonPrefixes", []):
            ids.append(cp["Prefix"][len("ephemeral/") :].rstrip("/"))
            if len(ids) >= _SWEEP_MAX_PREFIXES:
                return ids
    return ids


def _sweep(_event: Mapping[str, Any]) -> Dict[str, Any]:
    """Hourly safety net (EventBridge): delete ephemeral/ objects whose shred never ran.

    Deletes a session's objects only if its session item is gone, or it expired
    more than SWEEP_AFTER_EXPIRY_SEC ago. Never touches vault/. It does not
    write cloud_proven or a receipt: those come only from the session's own
    workflow. Logs counts only.
    """
    bucket = os.environ["BUCKET_NAME"]
    table = _get_table()
    now = int(time.time())
    min_age = _sweep_after_expiry_sec()
    checked = swept = deleted = 0
    for session_id in _session_prefixes(bucket):
        checked += 1
        if session_id in (".", "..") or not _SAFE_SEGMENT_RE.match(session_id):
            continue  # not a key ApiFn would ever create; leave it for the lifecycle rule
        item = table.get_item(Key={"pk": f"SESSION#{session_id}", "sk": "META"}, ConsistentRead=True).get("Item")
        if item is not None and now < int(item.get("expires_at", 0)) + min_age:
            continue
        deleted += _delete_prefix(bucket, f"ephemeral/{session_id}/")
        swept += 1
    if swept:
        shredprint_metrics.emit("OrphansSwept", swept)
    return {"prefixes_checked": checked, "orphans_swept": swept, "objects_deleted": deleted}


def lambda_handler(event: Mapping[str, Any], _context: Any) -> Dict[str, Any]:
    """Entry point (`action`): register_token | shred (Step Functions), sweep (hourly EventBridge)."""
    action = event.get("action")
    if action == "register_token":
        return _register_token(event)
    if action == "shred":
        return _shred(event)
    if action == "sweep":
        return _sweep(event)
    raise ShredderInputError("action must be register_token, shred or sweep")
