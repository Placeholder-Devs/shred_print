"""Tests for ShredderFn (handler.py) and ShredTriggerFn (trigger.py).

moto fakes S3 + DynamoDB. Step Functions is a recording mock, and DynamoDB
Stream records are built from the real table items, so the end-to-end tests run
the UNCHANGED ApiFn / WsRouterFn code and check that their status changes drive
the shredder correctly.
"""

import json
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock

import boto3
import pytest
from boto3.dynamodb.types import TypeSerializer
from botocore.exceptions import ClientError
from moto import mock_aws

BACKEND_DIR = str(Path(__file__).resolve().parents[2])
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from api_fn import handler as api_handler  # noqa: E402
from shredder_fn import handler as shredder  # noqa: E402
from shredder_fn import trigger  # noqa: E402
from ws_router_fn import handler as ws_handler  # noqa: E402

REGION = "ap-south-1"
TABLE = "shredprint-test-table"
BUCKET = "shredprint-test-bucket"
SM_ARN = "arn:aws:states:ap-south-1:123456789012:stateMachine:ShredWorkflow"
_SER = TypeSerializer()


@pytest.fixture
def env(monkeypatch):
    with mock_aws():
        monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
        monkeypatch.setenv("TABLE_NAME", TABLE)
        monkeypatch.setenv("BUCKET_NAME", BUCKET)
        monkeypatch.setenv("ALLOW_DEV_AUTH", "true")
        monkeypatch.setenv("STATE_MACHINE_ARN", SM_ARN)
        monkeypatch.setenv("SHRED_GRACE_SEC", "15")
        for mod in (shredder, api_handler):
            mod._DDB_RESOURCE = None
            mod._S3_CLIENT = None
        api_handler._DDB_CLIENT = None
        ws_handler._DDB_RESOURCE = None

        ddb = boto3.client("dynamodb", region_name=REGION)
        ddb.create_table(
            TableName=TABLE,
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": REGION})

        sfn = MagicMock()
        monkeypatch.setattr(trigger, "_SFN_CLIENT", sfn)
        mgmt = MagicMock()
        monkeypatch.setattr(ws_handler, "_get_mgmt_client", lambda _event: mgmt)
        yield ddb, s3, sfn


def _table():
    return boto3.resource("dynamodb", region_name=REGION).Table(TABLE)


def _meta(session_id):
    return _table().get_item(Key={"pk": f"SESSION#{session_id}", "sk": "META"}, ConsistentRead=True).get("Item")


def _put_session(session_id="sess-1", status="PENDING", print_count=0, ttl=60):
    _table().put_item(
        Item={
            "pk": f"SESSION#{session_id}",
            "sk": "META",
            "session_id": session_id,
            "owner_id": "user-123",
            "status": status,
            "owner_approved": status != "PENDING",
            "max_prints": 1,
            "print_count": print_count,
            "failed_attempts": 0,
            "max_attempts": 5,
            "expires_at": int(time.time()) + ttl,
        }
    )


def _put_object(s3, key, body=b"\x00ciphertext"):
    s3.put_object(Bucket=BUCKET, Key=key, Body=body)


def _keys(s3, prefix):
    return [o["Key"] for o in s3.list_objects_v2(Bucket=BUCKET, Prefix=prefix).get("Contents", [])]


def _stream_record(event_name, new=None, old=None, seq="1"):
    ddb = {"SequenceNumber": seq}
    if new is not None:
        ddb["NewImage"] = {k: _SER.serialize(v) for k, v in new.items()}
    if old is not None:
        ddb["OldImage"] = {k: _SER.serialize(v) for k, v in old.items()}
    return {"eventName": event_name, "dynamodb": ddb}


# --------------------------------------------------------------------------- ShredderFn


def test_register_token_stores_token_on_session(env):
    _put_session()
    out = shredder.lambda_handler({"action": "register_token", "session_id": "sess-1", "task_token": "TOKEN-abc"}, None)
    assert out == {"session_id": "sess-1", "registered": True}
    assert _meta("sess-1")["shred_task_token"] == "TOKEN-abc"
    assert "TOKEN" not in json.dumps(out), "the task token must never be returned"


def test_register_token_for_missing_session_does_not_create_it(env):
    out = shredder.lambda_handler({"action": "register_token", "session_id": "ghost", "task_token": "T"}, None)
    assert out["registered"] is False
    assert _meta("ghost") is None


def test_shred_deletes_only_this_sessions_ephemeral_objects(env):
    _, s3, _ = env
    _put_session("sess-1")
    _put_object(s3, "ephemeral/sess-1/job-1.zt")
    _put_object(s3, "ephemeral/sess-1/job-2.zt")  # e.g. a re-presigned upload
    _put_object(s3, "ephemeral/sess-10/job-1.zt")  # other session with a similar id
    _put_object(s3, "vault/user-123/doc.zt")

    out = shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": "PRINTED"}, None)
    assert out["s3_deleted"] is True
    assert out["objects_deleted"] == 2
    assert _keys(s3, "ephemeral/sess-1/") == []
    assert _keys(s3, "ephemeral/sess-10/") == ["ephemeral/sess-10/job-1.zt"]
    assert _keys(s3, "vault/") == ["vault/user-123/doc.zt"]


def test_shred_is_idempotent_and_keeps_first_receipt(env):
    _, s3, _ = env
    _put_session("sess-1", status="WIPED", print_count=1)
    _put_object(s3, "ephemeral/sess-1/job-1.zt")
    _table().update_item(
        Key={"pk": "SESSION#sess-1", "sk": "META"},
        UpdateExpression="SET shred_task_token = :t",
        ExpressionAttributeValues={":t": "TOKEN"},
    )

    first = shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": "PRINTED"}, None)
    receipt1 = _meta("sess-1")["cloud_proven"]
    time.sleep(1.1)
    second = shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": "PRINTED"}, None)
    receipt2 = _meta("sess-1")["cloud_proven"]

    assert first["objects_deleted"] == 1
    assert second["objects_deleted"] == 0
    assert second["s3_deleted"] is True
    assert receipt1 == receipt2, "re-running must not rewrite the first deleted_at"
    assert receipt1["s3_deleted"] is True
    assert receipt1["cedar_revoked"] is True
    assert receipt1["shred_reason"] == "PRINTED"
    assert "shred_task_token" not in _meta("sess-1")
    assert _meta("sess-1")["status"] == "WIPED"


@pytest.mark.parametrize(
    "status, expected",
    [("PENDING", "EXPIRED"), ("APPROVED", "EXPIRED"), ("DENIED", "DENIED"), ("WIPED", "WIPED"), ("CONSUMED", "CONSUMED")],
)
def test_timeout_shred_expires_only_unfinished_sessions(env, status, expected):
    _put_session("sess-1", status=status, print_count=1 if status in ("WIPED", "CONSUMED") else 0)
    out = shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": "TIMEOUT"}, None)
    meta = _meta("sess-1")
    assert meta["status"] == expected
    assert out["cedar_revoked"] is True
    assert meta["cloud_proven"]["cedar_revoked"] is True


def test_shred_without_session_still_deletes_objects(env):
    _, s3, _ = env
    _put_object(s3, "ephemeral/gone-1/job.zt")
    out = shredder.lambda_handler({"action": "shred", "session_id": "gone-1", "reason": "TIMEOUT"}, None)
    assert out["s3_deleted"] is True and out["session_found"] is False
    assert _keys(s3, "ephemeral/gone-1/") == []


def test_shred_with_unknown_reason_still_deletes(env):
    _, s3, _ = env
    _put_session("sess-1")
    _put_object(s3, "ephemeral/sess-1/job.zt")
    out = shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": "???"}, None)
    assert out["reason"] == "UNKNOWN" and out["s3_deleted"] is True


@pytest.mark.parametrize("bad", ["", "..", "../vault", "a/b", "x" * 129, None, 5])
def test_shred_rejects_unsafe_session_ids(env, bad):
    _, s3, _ = env
    _put_object(s3, "vault/user-123/doc.zt")
    with pytest.raises(shredder.ShredderInputError):
        shredder.lambda_handler({"action": "shred", "session_id": bad, "reason": "TIMEOUT"}, None)
    assert _keys(s3, "vault/") == ["vault/user-123/doc.zt"]


def test_unknown_action_rejected(env):
    with pytest.raises(shredder.ShredderInputError):
        shredder.lambda_handler({"action": "delete_everything"}, None)


# --------------------------------------------------------------------------- ShredTriggerFn


def _session_image(**over):
    img = {
        "pk": "SESSION#sess-1",
        "sk": "META",
        "session_id": "sess-1",
        "status": "PENDING",
        "expires_at": int(time.time()) + 60,
    }
    img.update(over)
    return img


def test_trigger_starts_one_workflow_per_new_session(env):
    _, _, sfn = env
    out = trigger.lambda_handler({"Records": [_stream_record("INSERT", new=_session_image())]}, None)
    assert out == {"batchItemFailures": []}
    kwargs = sfn.start_execution.call_args.kwargs
    assert kwargs["stateMachineArn"] == SM_ARN
    assert kwargs["name"] == "sess-1"
    payload = json.loads(kwargs["input"])
    assert payload["session_id"] == "sess-1"
    assert 70 <= payload["wait_seconds"] <= 76  # ~60 s TTL + 15 s grace


def test_trigger_ignores_duplicate_start(env):
    _, _, sfn = env
    sfn.start_execution.side_effect = ClientError(
        {"Error": {"Code": "ExecutionAlreadyExists", "Message": "dup"}}, "StartExecution"
    )
    out = trigger.lambda_handler({"Records": [_stream_record("INSERT", new=_session_image())]}, None)
    assert out == {"batchItemFailures": []}


@pytest.mark.parametrize("status, outcome", [("DENIED", "DENIED"), ("WIPED", "PRINTED")])
def test_trigger_signals_on_deny_and_wipe(env, status, outcome):
    _, _, sfn = env
    old = _session_image(status="APPROVED", shred_task_token="TOK")
    new = _session_image(status=status, shred_task_token="TOK")
    trigger.lambda_handler({"Records": [_stream_record("MODIFY", new=new, old=old)]}, None)
    sfn.send_task_success.assert_called_once_with(taskToken="TOK", output=json.dumps({"outcome": outcome}))


def test_trigger_covers_deny_before_token_registered(env):
    _, _, sfn = env
    # 1) owner denies before the workflow registered its token: nothing to signal yet
    trigger.lambda_handler(
        {"Records": [_stream_record("MODIFY", new=_session_image(status="DENIED"), old=_session_image())]}, None
    )
    sfn.send_task_success.assert_not_called()
    # 2) the token write arrives with status already DENIED -> signal now
    trigger.lambda_handler(
        {
            "Records": [
                _stream_record(
                    "MODIFY",
                    new=_session_image(status="DENIED", shred_task_token="TOK"),
                    old=_session_image(status="DENIED"),
                )
            ]
        },
        None,
    )
    sfn.send_task_success.assert_called_once_with(taskToken="TOK", output=json.dumps({"outcome": "DENIED"}))


def test_trigger_does_not_resignal_unrelated_updates(env):
    _, _, sfn = env
    img = _session_image(status="WIPED", shred_task_token="TOK")
    trigger.lambda_handler({"Records": [_stream_record("MODIFY", new=dict(img, edge_attested={"x": 1}), old=img)]}, None)
    sfn.send_task_success.assert_not_called()


def test_trigger_ignores_pending_approved_consumed_and_non_session_items(env):
    _, _, sfn = env
    records = [
        _stream_record("MODIFY", new=_session_image(status=s, shred_task_token="TOK"), old=_session_image())
        for s in ("PENDING", "APPROVED", "CONSUMED", "EXPIRED")
    ]
    records.append(_stream_record("INSERT", new={"pk": "CODE#ZT123456", "sk": "SESSION", "session_id": "sess-1"}))
    records.append(_stream_record("INSERT", new={"pk": "CONN#abc", "sk": "META", "connection_id": "abc"}))
    records.append(_stream_record("REMOVE", old=_session_image()))
    out = trigger.lambda_handler({"Records": records}, None)
    assert out == {"batchItemFailures": []}
    sfn.send_task_success.assert_not_called()
    sfn.start_execution.assert_not_called()


def test_trigger_tolerates_stale_tokens_and_reports_real_failures(env):
    _, _, sfn = env
    sfn.send_task_success.side_effect = ClientError({"Error": {"Code": "TaskTimedOut", "Message": "late"}}, "SendTaskSuccess")
    rec = _stream_record(
        "MODIFY", new=_session_image(status="DENIED", shred_task_token="TOK"), old=_session_image(shred_task_token="TOK"), seq="7"
    )
    assert trigger.lambda_handler({"Records": [rec]}, None) == {"batchItemFailures": []}

    sfn.send_task_success.side_effect = ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "SendTaskSuccess")
    assert trigger.lambda_handler({"Records": [rec]}, None) == {"batchItemFailures": [{"itemIdentifier": "7"}]}


# --------------------------------------------------------------------------- end to end (unchanged ApiFn / WsRouterFn)


def _http(method, path, body, user="user-123", path_params=None):
    return api_handler.lambda_handler(
        {
            "rawPath": path,
            "headers": {"content-type": "application/json", "X-ZeroTrace-Dev-Auth": user},
            "pathParameters": path_params or {},
            "requestContext": {"http": {"method": method, "path": path}},
            "body": json.dumps(body),
        },
        None,
    )


class _Workflow:
    """Plays the Step Functions role: register on start, shred on signal or timeout."""

    def __init__(self, sfn):
        self.sfn = sfn
        self.shreds = []

    def run_start(self):
        sid = json.loads(self.sfn.start_execution.call_args.kwargs["input"])["session_id"]
        shredder.lambda_handler({"action": "register_token", "session_id": sid, "task_token": f"TOK-{sid}"}, None)
        return sid

    def deliver_signals(self):
        for call in self.sfn.send_task_success.call_args_list:
            sid = call.kwargs["taskToken"].removeprefix("TOK-")
            reason = json.loads(call.kwargs["output"])["outcome"]
            self.shreds.append(shredder.lambda_handler({"action": "shred", "session_id": sid, "reason": reason}, None))


def _replay_stream(before, after, event_name="MODIFY"):
    """Feed the trigger the stream record DynamoDB would emit for before -> after."""
    return trigger.lambda_handler({"Records": [_stream_record(event_name, new=after, old=before)]}, None)


def test_end_to_end_deny_shreds_immediately(env):
    _, s3, sfn = env
    created = json.loads(_http("POST", "/v1/sessions", {"owner_id": "user-123"})["body"])
    sid = created["session_id"]
    _replay_stream(None, _meta(sid), "INSERT")

    wf = _Workflow(sfn)
    before = _meta(sid)
    assert wf.run_start() == sid
    _replay_stream(before, _meta(sid))  # token registered while PENDING: no signal

    presign = json.loads(_http("POST", "/v1/presign/ephemeral", {"session_id": sid, "job_id": "job-1"})["body"])
    _put_object(s3, presign["key"])

    before = _meta(sid)
    deny = _http("POST", f"/v1/sessions/{sid}/deny", {"owner_id": "user-123"}, path_params={"session_id": sid})
    assert deny["statusCode"] == 200
    _replay_stream(before, _meta(sid))
    wf.deliver_signals()

    assert [s["reason"] for s in wf.shreds] == ["DENIED"]
    assert _keys(s3, f"ephemeral/{sid}/") == []
    meta = _meta(sid)
    assert meta["status"] == "DENIED"
    assert meta["cloud_proven"]["s3_deleted"] is True
    assert meta["cloud_proven"]["shred_reason"] == "DENIED"


def test_end_to_end_print_shreds_after_wipe_attestation(env):
    _, s3, sfn = env
    sid = json.loads(_http("POST", "/v1/sessions", {"owner_id": "user-123"})["body"])["session_id"]
    _replay_stream(None, _meta(sid), "INSERT")
    wf = _Workflow(sfn)
    wf.run_start()
    key = json.loads(_http("POST", "/v1/presign/ephemeral", {"session_id": sid, "job_id": "job-1"})["body"])["key"]
    _put_object(s3, key)

    # Kiosk pairs over WS, owner approves over HTTP, kiosk picks up and attests the wipe.
    code = _meta(sid)["code"]
    ws_handler.lambda_handler(
        {
            "requestContext": {"routeKey": "$connect", "connectionId": "conn-k", "domainName": "d", "stage": "prod"},
            "queryStringParameters": {"role": "kiosk", "user_id": "kiosk-01"},
        },
        None,
    )
    ws_handler.lambda_handler(
        {
            "requestContext": {"routeKey": "pair", "connectionId": "conn-k", "domainName": "d", "stage": "prod"},
            "body": json.dumps({"action": "pair", "code": code}),
        },
        None,
    )
    assert _http("POST", f"/v1/sessions/{sid}/approve", {"owner_id": "user-123"}, path_params={"session_id": sid})["statusCode"] == 200
    assert _http("POST", "/v1/sessions/pickup", {"code": code, "kiosk_id": "kiosk-01"}, user="kiosk-01")["statusCode"] == 200
    assert _keys(s3, f"ephemeral/{sid}/") == [key], "must not shred before the print finishes"

    before = _meta(sid)
    res = ws_handler.lambda_handler(
        {
            "requestContext": {"routeKey": "wipe-attestation", "connectionId": "conn-k", "domainName": "d", "stage": "prod"},
            "body": json.dumps(
                {"action": "wipe-attestation", "wiped_bytes": 2048, "verified_zero": True, "key_pinned": True, "buffer_pinned": True}
            ),
        },
        None,
    )
    assert res["statusCode"] == 200
    _replay_stream(before, _meta(sid))
    wf.deliver_signals()

    assert [s["reason"] for s in wf.shreds] == ["PRINTED"]
    assert _keys(s3, f"ephemeral/{sid}/") == []
    meta = _meta(sid)
    assert meta["status"] == "WIPED"
    assert meta["cloud_proven"]["s3_deleted"] is True and meta["cloud_proven"]["cedar_revoked"] is True
    assert meta["edge_attested"]["kiosk_wipe_reported"] is True

    # Replay after shred: the used code is refused.
    replay = _http("POST", "/v1/sessions/pickup", {"code": code, "kiosk_id": "kiosk-01"}, user="kiosk-01")
    assert replay["statusCode"] == 410


def test_end_to_end_timeout_shreds_and_blocks_pickup(env):
    _, s3, sfn = env
    sid = json.loads(_http("POST", "/v1/sessions", {"owner_id": "user-123"})["body"])["session_id"]
    _replay_stream(None, _meta(sid), "INSERT")
    _Workflow(sfn).run_start()
    key = json.loads(_http("POST", "/v1/presign/ephemeral", {"session_id": sid, "job_id": "job-1"})["body"])["key"]
    _put_object(s3, key)

    # Nobody prints or denies: Step Functions times out and runs the TIMEOUT shred.
    out = shredder.lambda_handler({"action": "shred", "session_id": sid, "reason": "TIMEOUT"}, None)
    assert out["s3_deleted"] is True
    assert _keys(s3, f"ephemeral/{sid}/") == []
    assert _meta(sid)["status"] == "EXPIRED"

    # Owner can't approve an expired session, and a kiosk can't pick it up.
    approve = _http("POST", f"/v1/sessions/{sid}/approve", {"owner_id": "user-123"}, path_params={"session_id": sid})
    assert approve["statusCode"] == 410
    code = _meta(sid)["code"]
    assert _http("POST", "/v1/sessions/pickup", {"code": code, "kiosk_id": "kiosk-01"}, user="kiosk-01")["statusCode"] == 410


# --------------------------------------------------------------------------- KMS-signed receipt

import base64  # noqa: E402
from decimal import Decimal  # noqa: E402

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.serialization import load_der_public_key  # noqa: E402

from api_fn import receipts as api_receipts  # noqa: E402
from shredder_fn import receipt as receipt_mod  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]

_EDGE = {
    "kiosk_id": "kiosk-01",
    "kiosk_wipe_reported": True,
    "key_pinned": True,
    "buffer_pinned": False,
    "wiped_bytes": 2048,
    "attested_at": 1797500120,
}


@pytest.fixture
def kms_key(env, monkeypatch):
    key_arn = boto3.client("kms", region_name=REGION).create_key(
        KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY"
    )["KeyMetadata"]["Arn"]
    monkeypatch.setenv("RECEIPT_KEY_ID", key_arn)
    shredder._KMS_CLIENT = None
    api_receipts._KMS_CLIENT = None
    api_receipts._PUBLIC_KEY_CACHE.clear()
    return key_arn


def _verify(receipt, public_key_der):
    """What a phone / browser does: canonical JSON without signature_b64, ECDSA P-256 SHA-256."""
    load_der_public_key(public_key_der).verify(
        base64.b64decode(receipt["signature_b64"]),
        receipt_mod.canonical_json(receipt),
        ec.ECDSA(hashes.SHA256()),
    )


def _public_key_der(key_arn):
    return boto3.client("kms", region_name=REGION).get_public_key(KeyId=key_arn)["PublicKey"]


def _wiped_session(s3, session_id="sess-1"):
    _put_session(session_id, status="WIPED", print_count=1)
    _table().update_item(
        Key={"pk": f"SESSION#{session_id}", "sk": "META"},
        UpdateExpression="SET edge_attested = :e",
        ExpressionAttributeValues={":e": _EDGE},
    )
    _put_object(s3, f"ephemeral/{session_id}/job-1.zt")


def test_canonical_json_sorts_keys_drops_signature_and_converts_decimals():
    data = {"b": Decimal("2"), "a": {"z": True, "y": None}, "signature_b64": "x"}
    assert receipt_mod.canonical_json(data) == b'{"a":{"y":null,"z":true},"b":2}'
    with pytest.raises(ValueError):
        receipt_mod.canonical_json({"a": Decimal("1.5")})


def test_print_shred_stores_signed_receipt_that_verifies(env, kms_key):
    _, s3, _ = env
    _wiped_session(s3)
    before = int(time.time())
    out = shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": "PRINTED"}, None)
    assert out["receipt_signed"] is True

    meta = _meta("sess-1")
    receipt = receipt_mod.to_plain(meta["receipt"])
    assert set(receipt) == {
        "receipt_version", "session_id", "cloud_proven", "edge_attested",
        "kms_key_id", "signing_algorithm", "signature_b64",
    }
    assert receipt["receipt_version"] == "1"
    assert receipt["session_id"] == "sess-1"
    assert receipt["kms_key_id"] == kms_key
    assert receipt["signing_algorithm"] == "ECDSA_SHA_256"
    assert receipt["cloud_proven"] == receipt_mod.to_plain(meta["cloud_proven"])
    assert receipt["cloud_proven"]["shred_reason"] == "PRINTED"
    assert receipt["edge_attested"] == _EDGE, "edge values copied exactly, buffer_pinned=False kept honest"
    _verify(receipt, _public_key_der(kms_key))

    tampered = json.loads(json.dumps(receipt))
    tampered["edge_attested"]["buffer_pinned"] = True
    with pytest.raises(InvalidSignature):
        _verify(tampered, _public_key_der(kms_key))

    # The session item (and so the receipt) outlives the session's own expiry.
    assert int(meta["ttl"]) >= before + shredder.DEFAULT_RECEIPT_RETENTION_SEC


@pytest.mark.parametrize("status, reason", [("DENIED", "DENIED"), ("PENDING", "TIMEOUT")])
def test_denied_or_timeout_receipt_has_null_edge_attested(env, kms_key, status, reason):
    _put_session("sess-1", status=status)
    shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": reason}, None)
    receipt = receipt_mod.to_plain(_meta("sess-1")["receipt"])
    assert receipt["edge_attested"] is None
    assert receipt["cloud_proven"]["shred_reason"] == reason
    _verify(receipt, _public_key_der(kms_key))


def test_reshred_never_resigns_or_overwrites_receipt(env, kms_key, monkeypatch):
    _, s3, _ = env
    _wiped_session(s3)
    shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": "PRINTED"}, None)
    first = _meta("sess-1")["receipt"]

    calls = []
    real_kms = shredder._get_kms_client()

    class _Spy:
        def sign(self, **kw):
            calls.append(kw)
            return real_kms.sign(**kw)

    monkeypatch.setattr(shredder, "_KMS_CLIENT", _Spy())
    time.sleep(1.1)
    out = shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": "PRINTED"}, None)
    assert out["receipt_signed"] is True
    assert calls == [], "a stored receipt is never signed again"
    assert _meta("sess-1")["receipt"] == first


def test_kms_failure_fails_the_task_so_step_functions_retries(env, kms_key, monkeypatch):
    _, s3, _ = env
    _wiped_session(s3)

    class _Down:
        def sign(self, **_kw):
            raise ClientError({"Error": {"Code": "KMSInternalException", "Message": "down"}}, "Sign")

    monkeypatch.setattr(shredder, "_KMS_CLIENT", _Down())
    with pytest.raises(ClientError):
        shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": "PRINTED"}, None)
    assert _keys(s3, "ephemeral/sess-1/") == [], "the S3 copy is deleted before signing"
    assert "receipt" not in _meta("sess-1")

    monkeypatch.setattr(shredder, "_KMS_CLIENT", None)  # KMS back: the retry signs
    shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": "PRINTED"}, None)
    assert "receipt" in _meta("sess-1")


def test_no_receipt_key_configured_means_no_receipt(env):
    _put_session("sess-1", status="DENIED")
    out = shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": "DENIED"}, None)
    assert out["receipt_signed"] is False
    assert "receipt" not in _meta("sess-1")


def test_receipt_route_owner_only_409_until_shredded(env, kms_key):
    _, s3, _ = env
    _wiped_session(s3)
    path = "/v1/sessions/sess-1/receipt"
    params = {"session_id": "sess-1"}

    not_ready = _http("GET", path, {}, path_params=params)
    assert not_ready["statusCode"] == 409
    assert json.loads(not_ready["body"])["error"] == "receipt_not_ready"

    shredder.lambda_handler({"action": "shred", "session_id": "sess-1", "reason": "PRINTED"}, None)

    assert _http("GET", path, {}, user="someone-else", path_params=params)["statusCode"] == 403
    assert _http("GET", "/v1/sessions/nope/receipt", {}, path_params={"session_id": "nope"})["statusCode"] == 404
    assert _http("GET", "/v1/sessions/../receipt", {}, path_params={"session_id": ".."})["statusCode"] == 400

    ok = _http("GET", path, {}, path_params=params)
    assert ok["statusCode"] == 200
    receipt = json.loads(ok["body"])
    assert "shred_task_token" not in ok["body"] and "sha256" not in ok["body"]

    pk = _http("GET", "/v1/receipts/public-key", {})
    assert pk["statusCode"] == 200
    pk_body = json.loads(pk["body"])
    assert pk_body["kms_key_id"] == receipt["kms_key_id"] == kms_key
    assert pk_body["signing_algorithm"] == "ECDSA_SHA_256"
    _verify(receipt, base64.b64decode(pk_body["public_key_spki_b64"]))


def test_public_key_route_without_key_returns_503(env):
    api_receipts._PUBLIC_KEY_CACHE.clear()
    res = _http("GET", "/v1/receipts/public-key", {})
    assert res["statusCode"] == 503
    assert json.loads(res["body"])["error"] == "receipts_unavailable"


def test_receipt_reference_vector_verifies():
    """docs/receipt_test_vector.json: a sample signed with a TEST key, for client tests."""
    vector = json.loads((REPO_ROOT / "docs" / "receipt_test_vector.json").read_text())
    receipt = vector["receipt"]
    assert receipt_mod.canonical_json(receipt).decode() == vector["canonical_json"]
    _verify(receipt, base64.b64decode(vector["public_key_spki_b64"]))


# --------------------------------------------------------------------------- hourly orphan sweep + metrics

import shredprint_metrics  # noqa: E402


def test_sweep_deletes_only_orphans_and_never_vault(env):
    _, s3, _ = env
    _put_session("live", ttl=60)                    # active: its workflow will shred it
    _put_session("just-expired", ttl=-60)           # expired 1 min ago: workflow still owns it
    _put_session("long-expired", ttl=-3600)         # expired 1 h ago: shred never ran
    for sid in ("live", "just-expired", "long-expired", "no-session"):
        _put_object(s3, f"ephemeral/{sid}/job-1.zt")
    _put_object(s3, "vault/user-123/doc.zt")

    out = shredder.lambda_handler({"action": "sweep"}, None)
    assert out == {"prefixes_checked": 4, "orphans_swept": 2, "objects_deleted": 2}
    assert _keys(s3, "ephemeral/live/") and _keys(s3, "ephemeral/just-expired/")
    assert _keys(s3, "ephemeral/long-expired/") == [] and _keys(s3, "ephemeral/no-session/") == []
    assert _keys(s3, "vault/") == ["vault/user-123/doc.zt"]
    # The sweep never writes proof: cloud_proven / receipts only come from the workflow.
    assert "cloud_proven" not in _meta("long-expired")


def test_sweep_with_nothing_to_do(env):
    assert shredder.lambda_handler({"action": "sweep"}, None) == {
        "prefixes_checked": 0, "orphans_swept": 0, "objects_deleted": 0,
    }


def test_metrics_are_emf_lines_without_ids(env, monkeypatch, capsys):
    shredprint_metrics.emit("Shredded", reason="PRINTED")
    assert capsys.readouterr().out == "", "no namespace configured: silent"

    monkeypatch.setenv("METRICS_NAMESPACE", "ShredPrint/Test")
    _, s3, _ = env
    _put_session("sess-metric", status="WIPED", print_count=1)
    _table().update_item(
        Key={"pk": "SESSION#sess-metric", "sk": "META"},
        UpdateExpression="SET edge_attested = :e",
        ExpressionAttributeValues={":e": {"attested_at": int(time.time()) - 3, "kiosk_id": "kiosk-01"}},
    )
    _put_object(s3, "ephemeral/sess-metric/job-1.zt")
    shredder.lambda_handler({"action": "shred", "session_id": "sess-metric", "reason": "PRINTED"}, None)

    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    by_name = {next(k for k in ln if k not in ("_aws", "Reason")): ln for ln in lines}
    assert by_name["Shredded"]["Reason"] == "PRINTED" and by_name["Shredded"]["Shredded"] == 1
    assert by_name["Shredded"]["_aws"]["CloudWatchMetrics"][0]["Namespace"] == "ShredPrint/Test"
    assert 2 <= by_name["ShredLatency"]["ShredLatency"] <= 10
    text = json.dumps(lines)
    assert "sess-metric" not in text and "kiosk-01" not in text and "user-123" not in text
