"""Tests for the Cedar (Amazon Verified Permissions) pickup check in api_fn/authz.py.

AVP is not called for real: a boto3 Stubber stands in for it and also checks that
every request matches the real AVP API shape. A second set of tests feeds the
same request into the real Cedar engine (cedarpy) with policies/pickup_policy.cedar
and the strict schema, so the attributes we send are the ones the policy expects.
"""

import json
import sys
from decimal import Decimal
from pathlib import Path

import boto3
import cedarpy
import pytest
from botocore.stub import ANY, Stubber
from moto import mock_aws

BACKEND_DIR = str(Path(__file__).resolve().parents[2])
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from api_fn import authz  # noqa: E402
from api_fn import handler as api_handler  # noqa: E402

REGION = "ap-south-1"
TABLE = "zerotrace-test-table"
BUCKET = "zerotrace-test-bucket"
POLICY_STORE = "ps-test-store"
OWNER = "user-123"
KIOSK = "kiosk-01"

POLICIES_DIR = Path(__file__).resolve().parents[3] / "policies"
POLICY_TEXT = (POLICIES_DIR / "pickup_policy.cedar").read_text(encoding="utf-8")
SCHEMA = json.loads((POLICIES_DIR / "schema.cedarschema.json").read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- fixtures


@pytest.fixture
def aws_env(monkeypatch):
    with mock_aws():
        monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
        monkeypatch.setenv("TABLE_NAME", TABLE)
        monkeypatch.setenv("BUCKET_NAME", BUCKET)
        monkeypatch.setenv("ALLOW_DEV_AUTH", "true")
        monkeypatch.delenv("POLICY_STORE_ID", raising=False)

        api_handler._DDB_RESOURCE = None
        api_handler._DDB_CLIENT = None
        api_handler._S3_CLIENT = None
        monkeypatch.setattr(authz, "_AVP_CLIENT", None)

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
        boto3.client("s3", region_name=REGION).create_bucket(
            Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": REGION}
        )
        yield


@pytest.fixture
def avp(aws_env, monkeypatch):
    """A stubbed AVP client wired into authz, with POLICY_STORE_ID set."""
    monkeypatch.setenv("POLICY_STORE_ID", POLICY_STORE)
    client = boto3.client("verifiedpermissions", region_name=REGION)
    monkeypatch.setattr(authz, "_AVP_CLIENT", client)
    with Stubber(client) as stubber:
        yield stubber
        stubber.assert_no_pending_responses()


# --------------------------------------------------------------------------- helpers


def _event(method, path, body=None, user=OWNER, cognito=False):
    headers = {"content-type": "application/json"}
    req_ctx = {"http": {"method": method, "path": path}}
    if cognito:
        req_ctx["authorizer"] = {"jwt": {"claims": {"sub": user}}}
    else:
        headers["X-ZeroTrace-Dev-Auth"] = user
    return {
        "rawPath": path,
        "headers": headers,
        "pathParameters": {},
        "requestContext": req_ctx,
        "body": json.dumps(body) if body is not None else "",
    }


def _call(method, path, body=None, user=OWNER, cognito=False):
    resp = api_handler.lambda_handler(_event(method, path, body, user, cognito), None)
    return resp["statusCode"], json.loads(resp["body"])


def _approved_session(cognito=False):
    """Owner creates a session, gets the ephemeral upload key, and approves it."""
    status, created = _call("POST", "/v1/sessions", {"owner_id": OWNER}, cognito=cognito)
    assert status == 201, created
    sid = created["session_id"]
    status, body = _call(
        "POST",
        "/v1/presign/ephemeral",
        {"session_id": sid, "job_id": "job-1", "operation": "PUT"},
        cognito=cognito,
    )
    assert status == 200, body
    status, body = _call(
        "POST", f"/v1/sessions/{sid}/approve", {"owner_id": OWNER}, cognito=cognito
    )
    assert status == 200, body
    return created


def _pickup(code, cognito=False):
    return _call("POST", "/v1/sessions/pickup", {"code": code}, user=KIOSK, cognito=cognito)


def _session_item(sid):
    return api_handler._get_session_meta(sid)


def _expected_request(created):
    """What authz must send to AVP for a fresh, approved session."""
    item = {
        "max_prints": 1,
        "print_count": 0,
        "owner_approved": True,
        "failed_attempts": 0,
        "max_attempts": 5,
        "expires_at": created["expires_at"],
    }
    req = authz.build_pickup_request(POLICY_STORE, created["session_id"], KIOSK, item, 0)
    req["context"] = ANY  # "now" is the handler's clock
    return req


def _avp_answer(decision):
    return {"decision": decision, "determiningPolicies": [], "errors": []}


# ------------------------------------------- the request evaluates right in real Cedar

APPROVED = {
    "max_prints": Decimal(1),
    "print_count": Decimal(0),
    "owner_approved": True,
    "failed_attempts": Decimal(0),
    "max_attempts": Decimal(5),
    "expires_at": Decimal(1797500300),
}
NOW = 1797500000


def _evaluate_locally(request):
    """Run an AVP IsAuthorized request through cedarpy with the real policy + schema."""

    def plain(value):
        ((_kind, raw),) = value.items()
        return raw

    def uid(ref):
        return {"type": ref["entityType"], "id": ref["entityId"]}

    def euid(ref):
        return f'{ref["entityType"]}::"{ref["entityId"]}"'

    session = request["entities"]["entityList"][0]
    entities = [
        {
            "uid": uid(session["identifier"]),
            "attrs": {k: plain(v) for k, v in session["attributes"].items()},
            "parents": [],
        },
        {"uid": uid(request["principal"]), "attrs": {}, "parents": []},
    ]
    action = request["action"]
    cedar_request = {
        "principal": euid(request["principal"]),
        "action": f'{action["actionType"]}::"{action["actionId"]}"',
        "resource": euid(request["resource"]),
        "context": {k: plain(v) for k, v in request["context"]["contextMap"].items()},
    }
    return cedarpy.is_authorized(
        request=cedar_request, policies=POLICY_TEXT, entities=entities, schema=SCHEMA
    )


def test_request_for_approved_session_is_allowed_by_real_cedar_policy():
    request = authz.build_pickup_request(POLICY_STORE, "sess-1", KIOSK, APPROVED, NOW)
    result = _evaluate_locally(request)
    assert result.diagnostics.errors == []
    assert result.decision == cedarpy.Decision.Allow


@pytest.mark.parametrize(
    "change, now",
    [
        ({"print_count": Decimal(1)}, NOW),  # already printed (replay)
        ({"owner_approved": False}, NOW),  # owner has not approved / denied
        ({"failed_attempts": Decimal(5)}, NOW),  # attempt lockout
        ({}, 1797500300),  # TTL expired (now == expires_at)
    ],
    ids=["replay", "not-approved", "lockout", "expired"],
)
def test_request_for_bad_session_is_denied_by_real_cedar_policy(change, now):
    item = {**APPROVED, **change}
    request = authz.build_pickup_request(POLICY_STORE, "sess-1", KIOSK, item, now)
    result = _evaluate_locally(request)
    assert result.diagnostics.errors == []
    assert result.decision == cedarpy.Decision.Deny


def test_request_converts_dynamodb_decimals_to_plain_ints():
    request = authz.build_pickup_request(POLICY_STORE, "sess-1", KIOSK, APPROVED, NOW)
    attrs = request["entities"]["entityList"][0]["attributes"]
    assert attrs["print_count"] == {"long": 0}
    assert type(attrs["expires_at"]["long"]) is int
    assert request["principal"] == {"entityType": "ZeroTrace::Kiosk", "entityId": KIOSK}
    assert request["context"] == {"contextMap": {"now": {"long": NOW}}}


# --------------------------------------------------- pickup goes through AVP (stubbed)


def test_pickup_allowed_by_cedar_returns_download_url(avp):
    created = _approved_session()
    avp.add_response("is_authorized", _avp_answer("ALLOW"), _expected_request(created))

    status, body = _pickup(created["code"])

    assert status == 200, body
    assert body["session_id"] == created["session_id"]
    assert body["ephemeral_get_url"].startswith("https://")
    assert int(_session_item(created["session_id"])["print_count"]) == 1


def test_pickup_denied_by_cedar_is_403_and_keeps_the_print_pass(avp):
    created = _approved_session()
    avp.add_response("is_authorized", _avp_answer("DENY"), _expected_request(created))

    status, body = _pickup(created["code"])

    assert status == 403
    assert body["error"] == "policy_deny"
    assert "ephemeral_get_url" not in body
    item = _session_item(created["session_id"])
    assert int(item["print_count"]) == 0
    assert item["status"] == "APPROVED"


def test_retry_after_cedar_deny_is_checked_again(avp):
    created = _approved_session()
    avp.add_response("is_authorized", _avp_answer("DENY"), _expected_request(created))
    avp.add_response("is_authorized", _avp_answer("ALLOW"), _expected_request(created))

    first_status, _ = _pickup(created["code"])
    retry_status, retry_body = _pickup(created["code"])

    assert first_status == 403
    assert retry_status == 200, retry_body


def test_replay_after_successful_pickup_never_reaches_cedar(avp):
    created = _approved_session()
    avp.add_response("is_authorized", _avp_answer("ALLOW"), _expected_request(created))
    assert _pickup(created["code"])[0] == 200

    # No second AVP answer is queued: the 410 must come before Cedar is asked.
    status, body = _pickup(created["code"])
    assert status == 410
    assert body["error"] == "session_gone"


def test_unapproved_pickup_is_rejected_before_cedar(avp):
    status, created = _call("POST", "/v1/sessions", {"owner_id": OWNER})
    assert status == 201
    status, body = _pickup(created["code"])
    assert status == 403
    assert body["error"] == "not_approved"


def test_pickup_fails_closed_when_avp_errors(avp):
    created = _approved_session()
    avp.add_client_error(
        "is_authorized",
        service_error_code="InternalServerException",
        http_status_code=500,
        expected_params=_expected_request(created),
    )

    status, body = _pickup(created["code"])

    assert status == 403
    assert body["error"] == "policy_unavailable"
    assert int(_session_item(created["session_id"])["print_count"]) == 0


def test_pickup_fails_closed_without_policy_store_in_cognito_mode(aws_env, monkeypatch):
    monkeypatch.setenv("ALLOW_DEV_AUTH", "false")
    created = _approved_session(cognito=True)

    status, body = _pickup(created["code"], cognito=True)

    assert status == 403
    assert body["error"] == "policy_unavailable"
    assert int(_session_item(created["session_id"])["print_count"]) == 0


def test_local_dev_without_policy_store_skips_cedar(aws_env, monkeypatch):
    class NoAvp:
        def is_authorized(self, **_kwargs):
            raise AssertionError("AVP must not be called without a policy store in dev mode")

    monkeypatch.setattr(authz, "_AVP_CLIENT", NoAvp())
    created = _approved_session()

    status, body = _pickup(created["code"])

    assert status == 200, body
