"""Unit tests for ApiFn using moto (DynamoDB + S3) and mocked concurrency."""

import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

# Ensure backend/ is importable
BACKEND_DIR = str(Path(__file__).resolve().parents[2])
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from api_fn import handler as api_handler  # noqa: E402


@pytest.fixture
def aws_env(monkeypatch):
    with mock_aws():
        region = "ap-south-1"
        monkeypatch.setenv("AWS_DEFAULT_REGION", region)
        monkeypatch.setenv("TABLE_NAME", "zerotrace-test-table")
        monkeypatch.setenv("BUCKET_NAME", "zerotrace-test-bucket")
        monkeypatch.setenv("ALLOW_DEV_AUTH", "true")

        # Reset cached clients so moto intercepts them cleanly per test
        api_handler._DDB_RESOURCE = None
        api_handler._DDB_CLIENT = None
        api_handler._S3_CLIENT = None

        ddb = boto3.client("dynamodb", region_name=region)
        ddb.create_table(
            TableName="zerotrace-test-table",
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": "GSI1PK", "AttributeType": "S"},
                {"AttributeName": "GSI1SK", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "GSI1",
                    "KeySchema": [
                        {"AttributeName": "GSI1PK", "KeyType": "HASH"},
                        {"AttributeName": "GSI1SK", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
        )

        s3 = boto3.client("s3", region_name=region)
        s3.create_bucket(
            Bucket="zerotrace-test-bucket",
            CreateBucketConfiguration={"LocationConstraint": region},
        )
        yield ddb, s3


def _http_event(
    method: str,
    path: str,
    body=None,
    dev_user: str | None = "user-123",
    jwt_sub: str | None = None,
    path_params: dict | None = None,
):
    headers = {"content-type": "application/json"}
    if dev_user is not None:
        headers["X-ZeroTrace-Dev-Auth"] = dev_user
    req_ctx = {"http": {"method": method, "path": path}}
    if jwt_sub is not None:
        req_ctx["authorizer"] = {"jwt": {"claims": {"sub": jwt_sub}}}
    return {
        "rawPath": path,
        "headers": headers,
        "pathParameters": path_params or {},
        "requestContext": req_ctx,
        "body": json.dumps(body) if body is not None else "",
    }


def _create_session(body=None, dev_user="user-123"):
    payload = {"owner_id": dev_user}
    payload.update(body or {})
    resp = api_handler.lambda_handler(_http_event("POST", "/v1/sessions", payload, dev_user=dev_user), None)
    assert resp["statusCode"] == 201, resp
    return json.loads(resp["body"])


def _presign_ephemeral(session_id, job_id="job-1", dev_user="user-123", operation="PUT"):
    return api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/presign/ephemeral",
            {"session_id": session_id, "job_id": job_id, "operation": operation},
            dev_user=dev_user,
        ),
        None,
    )


def _create_ready_session(body=None, job_id="job-1"):
    """Owner creates a session and uploads its ephemeral ciphertext (server records the key)."""
    created = _create_session(body)
    resp = _presign_ephemeral(created["session_id"], job_id)
    assert resp["statusCode"] == 200, resp
    created["ephemeral_key"] = json.loads(resp["body"])["key"]
    return created


def _approve(session_id, dev_user="user-123", body=None):
    payload = {"owner_id": "user-123"}
    payload.update(body or {})
    return api_handler.lambda_handler(
        _http_event(
            "POST",
            f"/v1/sessions/{session_id}/approve",
            payload,
            dev_user=dev_user,
            path_params={"session_id": session_id},
        ),
        None,
    )


def _pickup(code, kiosk_id="kiosk-01"):
    return api_handler.lambda_handler(
        _http_event("POST", "/v1/sessions/pickup", {"code": code, "kiosk_id": kiosk_id}, dev_user=kiosk_id),
        None,
    )


def test_health_is_public_even_without_dev_auth(aws_env, monkeypatch):
    monkeypatch.setenv("ALLOW_DEV_AUTH", "false")
    resp = api_handler.lambda_handler(
        _http_event("GET", "/health", dev_user=None), None
    )
    assert resp["statusCode"] == 200
    assert json.loads(resp["body"]) == {"status": "ok", "service": "zerotrace-api"}


def test_auth_slip_rule_toggle(aws_env, monkeypatch):
    # When ALLOW_DEV_AUTH=false, X-ZeroTrace-Dev-Auth MUST be ignored -> 401
    monkeypatch.setenv("ALLOW_DEV_AUTH", "false")
    resp = api_handler.lambda_handler(
        _http_event("POST", "/v1/sessions", {"owner_id": "user-123"}, dev_user="user-123"),
        None,
    )
    assert resp["statusCode"] == 401

    # With Cognito JWT claims, succeeds even when ALLOW_DEV_AUTH=false
    resp_jwt = api_handler.lambda_handler(
        _http_event("POST", "/v1/sessions", {"owner_id": "user-123"}, dev_user=None, jwt_sub="user-123"),
        None,
    )
    assert resp_jwt["statusCode"] == 201


def test_cloud_vault_is_opt_in(aws_env, monkeypatch):
    vault_body = {"user_id": "user-123", "doc_id": "doc-abc", "operation": "PUT"}
    # Phone-Only Vault default: vault/ presign is disabled.
    disabled = api_handler.lambda_handler(_http_event("POST", "/v1/presign/vault", vault_body), None)
    assert disabled["statusCode"] == 404
    assert json.loads(disabled["body"])["error"] == "cloud_vault_disabled"

    monkeypatch.setenv("ENABLE_CLOUD_VAULT", "true")
    resp_put = api_handler.lambda_handler(_http_event("POST", "/v1/presign/vault", vault_body), None)
    assert resp_put["statusCode"] == 200
    body_put = json.loads(resp_put["body"])
    assert body_put["key"] == "vault/user-123/doc-abc.zt"
    assert body_put["operation"] == "PUT"
    assert body_put["expires_in"] == 300
    assert "https://" in body_put["url"]

    # Cross-user vault presign forbidden
    resp_forbidden = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/presign/vault",
            {"user_id": "other-user", "doc_id": "doc-abc", "operation": "GET"},
            dev_user="user-123",
        ),
        None,
    )
    assert resp_forbidden["statusCode"] == 403

    # Path traversal rejected
    resp_bad = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/presign/vault",
            {"user_id": "user-123", "doc_id": "../evil", "operation": "GET"},
        ),
        None,
    )
    assert resp_bad["statusCode"] == 400


def test_presign_ephemeral_is_owner_scoped_put_only(aws_env):
    # Session outlives the 120 s PUT maximum, so the full maximum is granted.
    created = _create_session({"ttl_seconds": 300})
    sid = created["session_id"]

    resp = _presign_ephemeral(sid, "job-456")
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["key"] == f"ephemeral/{sid}/job-456.zt"
    assert body["operation"] == "PUT"
    assert body["expires_in"] == 120

    # Key is recorded server-side on the session.
    meta = api_handler._get_table().get_item(Key={"pk": f"SESSION#{sid}", "sk": "META"})["Item"]
    assert meta["ephemeral_key"] == f"ephemeral/{sid}/job-456.zt"

    # GET is never presigned here: only single-use pickup can download.
    get_resp = _presign_ephemeral(sid, "job-456", operation="GET")
    assert get_resp["statusCode"] == 403
    assert json.loads(get_resp["body"])["error"] == "use_pickup"

    # Another user cannot upload into (or read) this session.
    assert _presign_ephemeral(sid, "job-x", dev_user="attacker-999")["statusCode"] == 403
    # Unknown session / traversal
    assert _presign_ephemeral("no-such-session")["statusCode"] == 404
    assert _presign_ephemeral(sid, "../evil")["statusCode"] == 400

    # After approval the session no longer accepts uploads.
    assert _approve(sid)["statusCode"] == 200
    assert _presign_ephemeral(sid, "job-late")["statusCode"] == 410


def test_presign_ephemeral_put_never_outlives_session(aws_env):
    # A 30 s session must not get a 120 s upload URL: a late upload would land after
    # the shredder has already run (TTL + grace) and stay in S3 unshredded.
    created = _create_session({"ttl_seconds": 30})
    resp = _presign_ephemeral(created["session_id"])
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    remaining = created["expires_at"] - int(time.time())
    assert 1 <= body["expires_in"] <= 30
    assert body["expires_in"] <= remaining + 1
    assert "X-Amz-Expires=%d" % body["expires_in"] in body["url"]


def test_session_ephemeral_key_cannot_be_client_chosen(aws_env):
    resp = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/sessions",
            {"owner_id": "user-123", "ephemeral_key": "ephemeral/someone-else/job.zt"},
        ),
        None,
    )
    assert resp["statusCode"] == 400

    a = _create_ready_session()
    b = _create_ready_session()
    # Approving with another session's object is rejected.
    bad = _approve(a["session_id"], body={"ephemeral_key": b["ephemeral_key"]})
    assert bad["statusCode"] == 400


def test_default_ttl_comes_from_print_ttl_setting(aws_env, monkeypatch):
    monkeypatch.setenv("DEFAULT_PRINT_TTL_SEC", "60")
    before = int(time.time())
    created = _create_session()
    assert before + 60 <= created["expires_at"] <= int(time.time()) + 60

    explicit = _create_session({"ttl_seconds": 300})
    assert explicit["expires_at"] >= before + 300


def test_session_lifecycle_approve_and_single_use_pickup(aws_env):
    # 1. Create session + upload ephemeral ciphertext
    created = _create_ready_session({"ttl_seconds": 300, "max_attempts": 5}, job_id="job-456")
    session_id = created["session_id"]
    ephemeral_key = f"ephemeral/{session_id}/job-456.zt"
    assert created["ephemeral_key"] == ephemeral_key
    code = created["code"]
    assert created["status"] == "PENDING"
    assert created["max_prints"] == 1
    assert created["remaining_prints"] == 1
    assert code.startswith("ZT")

    # 2. Pickup before approval -> 403 Forbidden
    unapproved_pickup = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/sessions/pickup",
            {"code": code, "kiosk_id": "kiosk-01"},
            dev_user="kiosk-01",
        ),
        None,
    )
    assert unapproved_pickup["statusCode"] == 403

    # 3. Non-owner approve -> 403 Forbidden
    non_owner_approve = api_handler.lambda_handler(
        _http_event(
            "POST",
            f"/v1/sessions/{session_id}/approve",
            {"owner_id": "user-123"},
            dev_user="attacker-999",
            path_params={"session_id": session_id},
        ),
        None,
    )
    assert non_owner_approve["statusCode"] == 403

    # 4. Owner approve -> 200 OK
    approve_resp = api_handler.lambda_handler(
        _http_event(
            "POST",
            f"/v1/sessions/{session_id}/approve",
            {"owner_id": "user-123"},
            dev_user="user-123",
            path_params={"session_id": session_id},
        ),
        None,
    )
    assert approve_resp["statusCode"] == 200
    assert json.loads(approve_resp["body"])["owner_approved"] is True

    # 5. First pickup -> 200 OK
    pickup1 = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/sessions/pickup",
            {"code": code, "kiosk_id": "kiosk-01"},
            dev_user="kiosk-01",
        ),
        None,
    )
    assert pickup1["statusCode"] == 200
    p1_body = json.loads(pickup1["body"])
    assert p1_body["session_id"] == session_id
    assert p1_body["ephemeral_key"] == ephemeral_key
    assert p1_body["expires_in"] == 60
    assert "https://" in p1_body["ephemeral_get_url"]

    # 6. Second pickup -> 410 Gone (max_prints=1 exhausted)
    pickup2 = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/sessions/pickup",
            {"code": code, "kiosk_id": "kiosk-01"},
            dev_user="kiosk-01",
        ),
        None,
    )
    assert pickup2["statusCode"] == 410


def test_pickup_unknown_code_denied_expired_and_lockout(aws_env):
    # Unknown code -> 404
    unknown = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/sessions/pickup",
            {"code": "ZT000000", "kiosk_id": "kiosk-01"},
            dev_user="kiosk-01",
        ),
        None,
    )
    assert unknown["statusCode"] == 404

    # Denied session -> 410
    c_deny = _create_ready_session()
    deny_resp = api_handler.lambda_handler(
        _http_event(
            "POST",
            f"/v1/sessions/{c_deny['session_id']}/deny",
            {"owner_id": "user-123"},
            path_params={"session_id": c_deny["session_id"]},
        ),
        None,
    )
    assert deny_resp["statusCode"] == 200
    assert json.loads(deny_resp["body"])["status"] == "DENIED"

    pickup_denied = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/sessions/pickup",
            {"code": c_deny["code"], "kiosk_id": "kiosk-01"},
            dev_user="kiosk-01",
        ),
        None,
    )
    assert pickup_denied["statusCode"] == 410

    # Attempt lockout -> 403 even after approval
    c_lock = _create_ready_session({"max_attempts": 2})
    for _ in range(2):
        r = api_handler.lambda_handler(
            _http_event(
                "POST",
                "/v1/sessions/pickup",
                {"code": c_lock["code"], "kiosk_id": "kiosk-01"},
                dev_user="kiosk-01",
            ),
            None,
        )
        assert r["statusCode"] == 403

    api_handler.lambda_handler(
        _http_event(
            "POST",
            f"/v1/sessions/{c_lock['session_id']}/approve",
            {"owner_id": "user-123"},
            path_params={"session_id": c_lock["session_id"]},
        ),
        None,
    )
    locked_pickup = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/sessions/pickup",
            {"code": c_lock["code"], "kiosk_id": "kiosk-01"},
            dev_user="kiosk-01",
        ),
        None,
    )
    assert locked_pickup["statusCode"] == 403

    # Expired TTL -> 410
    c_exp = _create_ready_session({"ttl_seconds": 300})
    api_handler.lambda_handler(
        _http_event(
            "POST",
            f"/v1/sessions/{c_exp['session_id']}/approve",
            {"owner_id": "user-123"},
            path_params={"session_id": c_exp["session_id"]},
        ),
        None,
    )
    # Force expires_at into the past directly in DDB
    table = api_handler._get_table()
    table.update_item(
        Key={"pk": f"SESSION#{c_exp['session_id']}", "sk": "META"},
        UpdateExpression="SET expires_at = :past",
        ExpressionAttributeValues={":past": int(time.time()) - 10},
    )
    expired_pickup = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/sessions/pickup",
            {"code": c_exp["code"], "kiosk_id": "kiosk-01"},
            dev_user="kiosk-01",
        ),
        None,
    )
    assert expired_pickup["statusCode"] == 410


def test_atomic_concurrent_pickup(aws_env):
    created = _create_ready_session()
    api_handler.lambda_handler(
        _http_event(
            "POST",
            f"/v1/sessions/{created['session_id']}/approve",
            {"owner_id": "user-123"},
            path_params={"session_id": created["session_id"]},
        ),
        None,
    )

    def _pickup(i: int):
        return api_handler.lambda_handler(
            _http_event(
                "POST",
                "/v1/sessions/pickup",
                {"code": created["code"], "kiosk_id": f"kiosk-{i}"},
                dev_user=f"kiosk-{i}",
            ),
            None,
        )["statusCode"]

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(_pickup, range(5)))

    assert statuses.count(200) == 1
    assert statuses.count(410) == 4


def test_pickup_bound_to_paired_kiosk(aws_env):
    created = _create_ready_session()
    sid = created["session_id"]
    # Simulate WsRouterFn pairing kiosk-01 over the WebSocket.
    api_handler._get_table().update_item(
        Key={"pk": f"SESSION#{sid}", "sk": "META"},
        UpdateExpression="SET paired_kiosk_id = :k, paired_connection_id = :c",
        ExpressionAttributeValues={":k": "kiosk-01", ":c": "conn-k1"},
    )
    assert _approve(sid)["statusCode"] == 200

    intruder = _pickup(created["code"], kiosk_id="kiosk-evil")
    assert intruder["statusCode"] == 403
    assert json.loads(intruder["body"])["error"] == "wrong_identity"

    assert _pickup(created["code"], kiosk_id="kiosk-01")["statusCode"] == 200


def test_pickup_kiosk_id_must_be_authenticated_caller(aws_env):
    created = _create_ready_session({"ttl_seconds": 300})
    code = created["code"]
    assert _approve(created["session_id"])["statusCode"] == 200

    # Caller "kiosk-evil" claims to be "kiosk-01".
    spoofed = api_handler.lambda_handler(
        _http_event("POST", "/v1/sessions/pickup", {"code": code, "kiosk_id": "kiosk-01"}, dev_user="kiosk-evil"),
        None,
    )
    assert spoofed["statusCode"] == 403
    assert json.loads(spoofed["body"])["error"] == "wrong_identity"

    # Omitting kiosk_id defaults to the caller's own identity.
    own = api_handler.lambda_handler(
        _http_event("POST", "/v1/sessions/pickup", {"code": code}, dev_user="kiosk-01"),
        None,
    )
    assert own["statusCode"] == 200
