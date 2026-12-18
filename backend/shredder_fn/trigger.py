"""Shred trigger Lambda (ShredTriggerFn): DynamoDB Stream -> shred workflow.

Listens to changes on SESSION#<id>/META items so the shredder needs no edits in
ApiFn or WsRouterFn:

- INSERT (session created)            -> StartExecution of the shred workflow
                                          (execution name = session_id, so a
                                          retried record can't start a second one)
- MODIFY to DENIED / WIPED with a
  registered task token                -> SendTaskSuccess {"outcome": DENIED|PRINTED}
                                          (wakes the workflow to shred now)

The task-token check runs on every MODIFY, so it also covers the race where the
owner denies before the workflow has registered its token: the token write is
itself a MODIFY that arrives with status already DENIED.

Never logs record images (they contain the task token).
"""

import json
import os
import time
from typing import Any, Dict, List, Mapping, Optional

import boto3
from boto3.dynamodb.types import TypeDeserializer
from botocore.exceptions import ClientError

# Seconds added to the session TTL before a timeout shred, so a download that
# started just before expiry can finish.
DEFAULT_GRACE_SEC = 15
_OUTCOME_BY_STATUS = {"DENIED": "DENIED", "WIPED": "PRINTED"}
# Errors meaning "this workflow already finished / token no longer valid".
_STALE_TOKEN_ERRORS = ("TaskDoesNotExist", "TaskTimedOut", "InvalidToken")

_SFN_CLIENT = None
_DESERIALIZER = TypeDeserializer()


def _get_sfn_client():
    global _SFN_CLIENT
    if _SFN_CLIENT is None:
        _SFN_CLIENT = boto3.client("stepfunctions")
    return _SFN_CLIENT


def _image(record: Mapping[str, Any], name: str) -> Optional[Dict[str, Any]]:
    raw = (record.get("dynamodb") or {}).get(name)
    if not raw:
        return None
    return {k: _DESERIALIZER.deserialize(v) for k, v in raw.items()}


def _is_session_meta(image: Optional[Mapping[str, Any]]) -> bool:
    return bool(
        image
        and str(image.get("pk", "")).startswith("SESSION#")
        and image.get("sk") == "META"
        and image.get("session_id")
    )


def _grace_seconds() -> int:
    try:
        return max(0, int(os.environ.get("SHRED_GRACE_SEC", DEFAULT_GRACE_SEC)))
    except ValueError:
        return DEFAULT_GRACE_SEC


def _start_workflow(new: Mapping[str, Any]) -> None:
    session_id = str(new["session_id"])
    remaining = int(new.get("expires_at", 0)) - int(time.time())
    wait_seconds = max(1, remaining) + _grace_seconds()
    try:
        _get_sfn_client().start_execution(
            stateMachineArn=os.environ["STATE_MACHINE_ARN"],
            name=session_id,
            input=json.dumps({"session_id": session_id, "wait_seconds": wait_seconds}),
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ExecutionAlreadyExists":
            raise


def _maybe_signal(old: Optional[Mapping[str, Any]], new: Mapping[str, Any]) -> None:
    outcome = _OUTCOME_BY_STATUS.get(str(new.get("status", "")))
    token = new.get("shred_task_token")
    if not outcome or not token:
        return
    old = old or {}
    status_changed = old.get("status") != new.get("status")
    token_new = old.get("shred_task_token") != token
    if not (status_changed or token_new):
        return  # unrelated update; we already signalled for this state
    try:
        _get_sfn_client().send_task_success(taskToken=token, output=json.dumps({"outcome": outcome}))
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") not in _STALE_TOKEN_ERRORS:
            raise


def lambda_handler(event: Mapping[str, Any], _context: Any) -> Dict[str, List[Dict[str, str]]]:
    """DynamoDB Streams batch handler with partial-batch failure reporting."""
    failures: List[Dict[str, str]] = []
    for record in event.get("Records", []):
        try:
            name = record.get("eventName")
            new = _image(record, "NewImage")
            if not _is_session_meta(new):
                continue
            if name == "INSERT":
                _start_workflow(new)
            elif name == "MODIFY":
                _maybe_signal(_image(record, "OldImage"), new)
        except Exception:  # noqa: BLE001 - report and let Lambda retry this record only
            seq = (record.get("dynamodb") or {}).get("SequenceNumber")
            if seq:
                failures.append({"itemIdentifier": seq})
    return {"batchItemFailures": failures}
