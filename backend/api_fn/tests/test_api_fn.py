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
        _http_event(
            "POST",
            "/v1/presign/vault",
            {"user_id": "user-123", "doc_id": "doc-1", "operation": "PUT"},
            dev_user="user-123",
        ),
        None,
    )
    assert resp["statusCode"] == 401

    # With Cognito JWT claims, succeeds even when ALLOW_DEV_AUTH=false
    resp_jwt = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/presign/vault",
            {"user_id": "user-123", "doc_id": "doc-1", "operation": "PUT"},
            dev_user=None,
            jwt_sub="user-123",
        ),
        None,
    )
    assert resp_jwt["statusCode"] == 200


def test_presign_vault_and_ephemeral(aws_env):
    resp_put = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/presign/vault",
            {
                "user_id": "user-123",
                "doc_id": "doc-abc",
                "operation": "PUT",
                "content_type": "application/octet-stream",
            },
        ),
        None,
    )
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

    resp_eph = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/presign/ephemeral",
            {
                "session_id": "sess-123",
                "job_id": "job-456",
                "operation": "PUT",
                "content_type": "application/octet-stream",
            },
        ),
        None,
    )
    assert resp_eph["statusCode"] == 200
    body_eph = json.loads(resp_eph["body"])
    assert body_eph["key"] == "ephemeral/sess-123/job-456.zt"
    assert body_eph["expires_in"] == 120


def test_session_lifecycle_approve_and_single_use_pickup(aws_env):
    # 1. Create session
    create_resp = api_handler.lambda_handler(
        _http_event(
            "POST",
            "/v1/sessions",
            {
                "owner_id": "user-123",
                "doc_key": "vault/user-123/doc-abc.zt",
                "ephemeral_key": "ephemeral/sess-123/job-456.zt",
                "ttl_seconds": 300,
                "max_attempts": 5,
            },
        ),
        None,
    )
    assert create_resp["statusCode"] == 201
    created = json.loads(create_resp["body"])
    session_id = created["session_id"]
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
            {
                "owner_id": "user-123",
                "ephemeral_key": "ephemeral/sess-123/job-456.zt",
            },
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
    assert p1_body["ephemeral_key"] == "ephemeral/sess-123/job-456.zt"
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
    c_deny = json.loads(
        api_handler.lambda_handler(
            _http_event(
                "POST",
                "/v1/sessions",
                {"owner_id": "user-123", "ephemeral_key": "ephemeral/s/j.zt"},
            ),
            None,
        )["body"]
    )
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
    c_lock = json.loads(
        api_handler.lambda_handler(
            _http_event(
                "POST",
                "/v1/sessions",
                {
                    "owner_id": "user-123",
                    "ephemeral_key": "ephemeral/s/j2.zt",
                    "max_attempts": 2,
                },
            ),
            None,
        )["body"]
    )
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
    c_exp = json.loads(
        api_handler.lambda_handler(
            _http_event(
                "POST",
                "/v1/sessions",
                {
                    "owner_id": "user-123",
                    "ephemeral_key": "ephemeral/s/j3.zt",
                    "ttl_seconds": 1,
                },
            ),
            None,
        )["body"]
    )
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
    created = json.loads(
        api_handler.lambda_handler(
            _http_event(
                "POST",
                "/v1/sessions",
                {
                    "owner_id": "user-123",
                    "ephemeral_key": "ephemeral/s/atomic.zt",
                },
            ),
            None,
        )["body"]
    )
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
