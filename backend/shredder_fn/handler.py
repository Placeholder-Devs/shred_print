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

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
VALID_REASONS = ("PRINTED", "DENIED", "TIMEOUT")
# Sessions still in these states can no longer be picked up once shredded.
_EXPIRABLE_STATUSES = ("PENDING", "APPROVED")
# Any of these means Cedar/the pickup path will refuse the session from now on.
_REVOKED_STATUSES = ("WIPED", "DENIED", "EXPIRED", "CONSUMED")

_DDB_RESOURCE = None
_S3_CLIENT = None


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

    return {
        "session_id": session_id,
        "reason": reason,
        "s3_deleted": s3_deleted,
        "cedar_revoked": cedar_revoked,
        "objects_deleted": objects_deleted,
        "session_found": session_found,
    }


def lambda_handler(event: Mapping[str, Any], _context: Any) -> Dict[str, Any]:
    """Entry point for the Step Functions tasks (`action`: register_token | shred)."""
    action = event.get("action")
    if action == "register_token":
        return _register_token(event)
    if action == "shred":
        return _shred(event)
    raise ShredderInputError("action must be register_token or shred")
