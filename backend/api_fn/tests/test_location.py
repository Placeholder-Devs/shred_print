"""Tests for POST /v1/sessions/{session_id}/location (api_fn/location.py).

DynamoDB is moto; Amazon Location Service is a small stub (get_geofence only).
"""

import json
import logging
import sys
import time
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from moto import mock_aws

BACKEND_DIR = str(Path(__file__).resolve().parents[2])
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from api_fn import handler as api_handler  # noqa: E402
from api_fn import location  # noqa: E402

REGION = "ap-south-1"
TABLE = "shredprint-location-test"
# A fake kiosk near Bengaluru MG Road (test coordinates only).
KIOSK_LAT, KIOSK_LNG = 12.9756, 77.6050


class _Geo:
    """Stub Location Service: geofences keyed by kiosk sub."""

    def __init__(self, fences=None, error=None):
        self.fences = fences or {}
        self.error = error
        self.calls = []

    def get_geofence(self, CollectionName, GeofenceId):
        self.calls.append((CollectionName, GeofenceId))
        if self.error:
            raise self.error
        if GeofenceId not in self.fences:
            raise ClientError({"Error": {"Code": "ResourceNotFoundException", "Message": "no"}}, "GetGeofence")
        lat, lng, radius = self.fences[GeofenceId]
        return {"GeofenceId": GeofenceId, "Geometry": {"Circle": {"Center": [lng, lat], "Radius": radius}}}


@pytest.fixture
def env(monkeypatch):
    with mock_aws():
        monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
        monkeypatch.setenv("TABLE_NAME", TABLE)
        monkeypatch.setenv("BUCKET_NAME", "unused")
        monkeypatch.setenv("ALLOW_DEV_AUTH", "true")
        monkeypatch.setenv("GEOFENCE_COLLECTION", "TestStack-kiosks")
        api_handler._DDB_RESOURCE = None
        boto3.client("dynamodb", region_name=REGION).create_table(
            TableName=TABLE,
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        geo = _Geo({"kiosk-01": (KIOSK_LAT, KIOSK_LNG, 200.0)})
        monkeypatch.setattr(location, "_GEO_CLIENT", geo)
        yield geo


def _session(session_id="sess-1", paired_kiosk_id="kiosk-01", status="PENDING", ttl=60):
    item = {
        "pk": f"SESSION#{session_id}",
        "sk": "META",
        "session_id": session_id,
        "owner_id": "user-123",
        "status": status,
        "max_prints": 1,
        "print_count": 0,
        "expires_at": int(time.time()) + ttl,
    }
    if paired_kiosk_id:
        item["paired_kiosk_id"] = paired_kiosk_id
    boto3.resource("dynamodb", region_name=REGION).Table(TABLE).put_item(Item=item)


def _check(body, session_id="sess-1", user="user-123"):
    path = f"/v1/sessions/{session_id}/location"
    res = api_handler.lambda_handler(
        {
            "rawPath": path,
            "headers": {"content-type": "application/json", "X-ZeroTrace-Dev-Auth": user},
            "pathParameters": {"session_id": session_id},
            "requestContext": {"http": {"method": "POST", "path": path}},
            "body": json.dumps(body),
        },
        None,
    )
    return res["statusCode"], json.loads(res["body"])


def test_distance_is_haversine_metres():
    assert location.distance_m(0, 0, 0, 0) == 0
    # One degree of latitude is ~111.2 km.
    assert abs(location.distance_m(12.0, 77.0, 13.0, 77.0) - 111_195) < 50


def test_phone_at_the_kiosk_is_verified(env):
    _session()
    status, body = _check({"lat": KIOSK_LAT + 0.0005, "lng": KIOSK_LNG})  # ~56 m north
    assert status == 200
    assert body["status"] == "VERIFIED"
    assert 40 <= body["distance_m"] <= 70
    assert env.calls == [("TestStack-kiosks", "kiosk-01")], "looks up the PAIRED kiosk's geofence"


def test_phone_far_away_is_too_far(env):
    _session()
    status, body = _check({"lat": KIOSK_LAT + 0.01, "lng": KIOSK_LNG})  # ~1.1 km
    assert status == 200
    assert body == {"status": "TOO_FAR", "distance_m": body["distance_m"]}
    assert 1000 < body["distance_m"] < 1200


@pytest.mark.parametrize(
    "case",
    ["no_paired_kiosk", "kiosk_not_registered", "location_service_error", "location_service_down", "no_collection"],
)
def test_anything_missing_or_failing_is_unverified_not_an_error(env, monkeypatch, case):
    if case == "no_paired_kiosk":
        _session(paired_kiosk_id=None)
    elif case == "kiosk_not_registered":
        _session(paired_kiosk_id="kiosk-unknown")
    else:
        _session()
    if case == "location_service_error":
        env.error = ClientError({"Error": {"Code": "AccessDeniedException", "Message": "x"}}, "GetGeofence")
    if case == "location_service_down":
        env.error = EndpointConnectionError(endpoint_url="https://geo.example")
    if case == "no_collection":
        monkeypatch.delenv("GEOFENCE_COLLECTION")
    status, body = _check({"lat": KIOSK_LAT, "lng": KIOSK_LNG})
    assert (status, body) == (200, {"status": "UNVERIFIED"})


@pytest.mark.parametrize(
    "bad",
    [{}, {"lat": "12.9", "lng": 77.6}, {"lat": True, "lng": 77.6}, {"lat": 91, "lng": 77.6}, {"lat": 12.9, "lng": -181}, {"lat": None, "lng": 1}],
)
def test_bad_coordinates_are_400(env, bad):
    _session()
    status, body = _check(bad)
    assert status == 400 and body["error"] == "invalid_location"


def test_owner_only_unknown_and_gone_sessions(env):
    _session()
    assert _check({"lat": 1, "lng": 1}, user="someone-else")[0] == 403
    assert _check({"lat": 1, "lng": 1}, session_id="nope")[0] == 404
    _session("sess-old", ttl=-5)
    assert _check({"lat": 1, "lng": 1}, session_id="sess-old")[0] == 410
    _session("sess-denied", status="DENIED")
    assert _check({"lat": 1, "lng": 1}, session_id="sess-denied")[0] == 410
    assert _check({"lat": 1, "lng": 1}, session_id="..")[0] == 400


def test_coordinates_never_logged_or_stored(env, caplog, capsys):
    _session()
    env.error = ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "GetGeofence")
    with caplog.at_level(logging.DEBUG):
        _check({"lat": 12.987654, "lng": 77.612345})
    printed = capsys.readouterr()
    for text in (caplog.text, printed.out, printed.err):
        assert "12.987654" not in text and "77.612345" not in text
    item = boto3.resource("dynamodb", region_name=REGION).Table(TABLE).get_item(
        Key={"pk": "SESSION#sess-1", "sk": "META"}
    )["Item"]
    assert "12.987654" not in json.dumps(item, default=str)


def test_cedar_deny_is_counted_as_a_metric(env, monkeypatch, capsys):
    """Dashboard 'Cedar denied pickups': ApiFn emits CedarDenied{Reason} (no IDs)."""
    from api_fn import authz

    monkeypatch.setenv("METRICS_NAMESPACE", "ShredPrint/Test")
    table = boto3.resource("dynamodb", region_name=REGION).Table(TABLE)
    exp = int(time.time()) + 60
    table.put_item(Item={"pk": "CODE#ZTTEST22", "sk": "SESSION", "session_id": "sess-c", "expires_at": exp})
    table.put_item(Item={
        "pk": "SESSION#sess-c", "sk": "META", "session_id": "sess-c", "owner_id": "user-123",
        "status": "APPROVED", "owner_approved": True, "max_prints": 1, "print_count": 0,
        "failed_attempts": 0, "max_attempts": 5, "expires_at": exp,
        "ephemeral_key": "ephemeral/sess-c/job-1.zt",
    })
    monkeypatch.setattr(authz, "authorize_pickup", lambda *a: authz._deny_response(403, "policy_deny", "no"))
    res = api_handler.lambda_handler(
        {
            "rawPath": "/v1/sessions/pickup",
            "headers": {"content-type": "application/json", "X-ZeroTrace-Dev-Auth": "kiosk-01"},
            "requestContext": {"http": {"method": "POST", "path": "/v1/sessions/pickup"}},
            "body": json.dumps({"code": "ZTTEST22"}),
        },
        None,
    )
    assert res["statusCode"] == 403
    line = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert line["CedarDenied"] == 1 and line["Reason"] == "policy_deny"
    assert "sess-c" not in json.dumps(line) and "kiosk-01" not in json.dumps(line)
    assert table.get_item(Key={"pk": "SESSION#sess-c", "sk": "META"})["Item"]["print_count"] == 0


def _get_kiosk_geofence(kiosk_id="kiosk-01", user="user-123"):
    path = f"/v1/kiosks/{kiosk_id}/geofence"
    res = api_handler.lambda_handler(
        {
            "rawPath": path,
            "headers": {"X-ZeroTrace-Dev-Auth": user},
            "pathParameters": {"kiosk_id": kiosk_id},
            "requestContext": {"http": {"method": "GET", "path": path}},
        },
        None,
    )
    return res["statusCode"], json.loads(res["body"])


def _get_session_geofence(session_id="sess-1", user="user-123"):
    path = f"/v1/sessions/{session_id}/geofence"
    res = api_handler.lambda_handler(
        {
            "rawPath": path,
            "headers": {"X-ZeroTrace-Dev-Auth": user},
            "pathParameters": {"session_id": session_id},
            "requestContext": {"http": {"method": "GET", "path": path}},
        },
        None,
    )
    return res["statusCode"], json.loads(res["body"])


def test_get_kiosk_geofence_found_and_no_logging(env, caplog, capsys):
    with caplog.at_level(logging.DEBUG):
        status, body = _get_kiosk_geofence("kiosk-01")
    assert status == 200
    assert body == {
        "status": "FOUND",
        "kiosk_id": "kiosk-01",
        "lat": KIOSK_LAT,
        "lng": KIOSK_LNG,
        "radius_m": 200.0,
        "location_source": "SELF_REPORTED",
    }
    assert env.calls == [("TestStack-kiosks", "kiosk-01")]
    printed = capsys.readouterr()
    for text in (caplog.text, printed.out, printed.err):
        assert str(KIOSK_LAT) not in text and str(KIOSK_LNG) not in text


def test_get_kiosk_geofence_errors_and_missing(env, monkeypatch):
    assert _get_kiosk_geofence("..") == (400, {"error": "invalid_kiosk_id", "message": "Invalid kiosk_id"})
    assert _get_kiosk_geofence("kiosk-unknown") == (200, {"status": "UNVERIFIED"})

    env.error = ClientError({"Error": {"Code": "AccessDeniedException", "Message": "x"}}, "GetGeofence")
    assert _get_kiosk_geofence("kiosk-01") == (200, {"status": "UNVERIFIED"})

    env.error = EndpointConnectionError(endpoint_url="https://geo.example")
    assert _get_kiosk_geofence("kiosk-01") == (200, {"status": "UNVERIFIED"})

    env.error = None
    monkeypatch.delenv("GEOFENCE_COLLECTION")
    assert _get_kiosk_geofence("kiosk-01") == (200, {"status": "UNVERIFIED"})


def test_get_session_geofence_found_for_owner(env):
    _session()
    status, body = _get_session_geofence("sess-1", user="user-123")
    assert status == 200
    assert body == {
        "status": "FOUND",
        "kiosk_id": "kiosk-01",
        "lat": KIOSK_LAT,
        "lng": KIOSK_LNG,
        "radius_m": 200.0,
        "location_source": "SELF_REPORTED",
    }
    assert env.calls == [("TestStack-kiosks", "kiosk-01")]


def test_get_session_geofence_unverified_and_access_checks(env):
    _session(paired_kiosk_id=None)
    assert _get_session_geofence("sess-1") == (200, {"status": "UNVERIFIED"})

    _session(session_id="sess-unreg", paired_kiosk_id="kiosk-unknown")
    assert _get_session_geofence("sess-unreg") == (200, {"status": "UNVERIFIED"})

    assert _get_session_geofence("sess-1", user="someone-else")[0] == 403
    assert _get_session_geofence("nope")[0] == 404
    assert _get_session_geofence("..")[0] == 400

    _session("sess-old", ttl=-5)
    assert _get_session_geofence("sess-old")[0] == 410
    _session("sess-denied", status="DENIED")
    assert _get_session_geofence("sess-denied")[0] == 410
