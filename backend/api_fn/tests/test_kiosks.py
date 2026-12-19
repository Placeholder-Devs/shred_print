"""Tests for shop self-registration: GET/POST /v1/kiosks/me (api_fn/kiosks.py).

DynamoDB is moto; Amazon Location Service is a small stub that keeps the
geofences it is given, so a registered shop can be checked end to end with the
real location route.
"""

import json
import logging
import sys
import time
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

BACKEND_DIR = str(Path(__file__).resolve().parents[2])
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from api_fn import handler as api_handler  # noqa: E402
from api_fn import location  # noqa: E402

REGION = "ap-south-1"
TABLE = "shredprint-kiosks-test"
SHOP_SUB = "3f1c2b9e-0000-4000-8000-00000000abcd"  # fake Cognito sub
OTHER_SUB = "9a9a9a9a-0000-4000-8000-000000000001"
# Fake shop near Bengaluru MG Road (test coordinates only).
SHOP = {"shop_name": "Test Print Shop", "address": "12 MG Road, Bengaluru", "lat": 12.9756, "lng": 77.6050}


class _Geo:
    def __init__(self, error=None):
        self.fences = {}
        self.error = error
        self.puts = []

    def put_geofence(self, CollectionName, GeofenceId, Geometry):
        if self.error:
            raise self.error
        self.puts.append((CollectionName, GeofenceId))
        self.fences[GeofenceId] = Geometry
        return {"GeofenceId": GeofenceId}

    def get_geofence(self, CollectionName, GeofenceId):
        if GeofenceId not in self.fences:
            raise ClientError({"Error": {"Code": "ResourceNotFoundException", "Message": "no"}}, "GetGeofence")
        return {"GeofenceId": GeofenceId, "Geometry": self.fences[GeofenceId]}


@pytest.fixture
def env(monkeypatch):
    with mock_aws():
        monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
        monkeypatch.setenv("TABLE_NAME", TABLE)
        monkeypatch.setenv("BUCKET_NAME", "unused")
        monkeypatch.setenv("ALLOW_DEV_AUTH", "false")  # real Cognito claims only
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
        geo = _Geo()
        monkeypatch.setattr(location, "_GEO_CLIENT", geo)
        yield geo


def _call(method, path, body=None, sub=SHOP_SUB, path_params=None):
    event = {
        "rawPath": path,
        "headers": {"content-type": "application/json"},
        "requestContext": {
            "http": {"method": method, "path": path},
            "authorizer": {"jwt": {"claims": {"sub": sub}}} if sub else {},
        },
    }
    if path_params:
        event["pathParameters"] = path_params
    if body is not None:
        event["body"] = json.dumps(body)
    res = api_handler.lambda_handler(event, None)
    return res["statusCode"], json.loads(res["body"])


def _item(sub=SHOP_SUB):
    return boto3.resource("dynamodb", region_name=REGION).Table(TABLE).get_item(
        Key={"pk": f"KIOSK#{sub}", "sk": "PROFILE"}
    ).get("Item")


def test_not_registered_yet(env):
    status, body = _call("GET", "/v1/kiosks/me")
    assert status == 200
    assert body == {"registered": False, "kiosk_id": SHOP_SUB, "radius_m": 200}


def test_register_then_get(env):
    status, body = _call("POST", "/v1/kiosks/me", SHOP)
    assert status == 200
    assert body["registered"] is True
    assert body["kiosk_id"] == SHOP_SUB
    assert body["shop_name"] == "Test Print Shop"
    assert body["address"] == "12 MG Road, Bengaluru"
    assert (body["lat"], body["lng"], body["radius_m"]) == (12.9756, 77.605, 200)
    assert body["location_source"] == "SELF_REPORTED"
    assert env.puts == [("TestStack-kiosks", SHOP_SUB)], "geofence ID is the caller's sub"
    assert env.fences[SHOP_SUB] == {"Circle": {"Center": [77.605, 12.9756], "Radius": 200}}, "[lng, lat]"

    status, got = _call("GET", "/v1/kiosks/me")
    assert status == 200 and got == body


def test_update_keeps_registered_at_and_moves_the_geofence(env):
    _, first = _call("POST", "/v1/kiosks/me", SHOP)
    time.sleep(1.1)
    status, second = _call("POST", "/v1/kiosks/me", {**SHOP, "lat": 12.9800, "shop_name": "Renamed Shop"})
    assert status == 200
    assert second["registered_at"] == first["registered_at"]
    assert second["updated_at"] > first["updated_at"]
    assert second["shop_name"] == "Renamed Shop"
    assert env.fences[SHOP_SUB]["Circle"]["Center"] == [77.605, 12.98]


def test_kiosk_id_comes_from_the_token_never_the_body(env):
    status, body = _call("POST", "/v1/kiosks/me", {**SHOP, "kiosk_id": OTHER_SUB})
    assert status == 403 and body["error"] == "wrong_identity"
    assert env.puts == [] and _item(OTHER_SUB) is None and _item() is None

    status, _ = _call("POST", "/v1/kiosks/me", {**SHOP, "kiosk_id": SHOP_SUB})
    assert status == 200, "sending your own ID is fine"


def test_one_shop_cannot_see_another(env):
    _call("POST", "/v1/kiosks/me", SHOP)
    status, body = _call("GET", "/v1/kiosks/me", sub=OTHER_SUB)
    assert status == 200 and body["registered"] is False and body["kiosk_id"] == OTHER_SUB


def test_needs_sign_in(env):
    assert _call("GET", "/v1/kiosks/me", sub=None)[0] == 401
    assert _call("POST", "/v1/kiosks/me", SHOP, sub=None)[0] == 401
    assert env.puts == []


@pytest.mark.parametrize(
    "change, error",
    [
        ({"shop_name": ""}, "invalid_shop_name"),
        ({"shop_name": "   "}, "invalid_shop_name"),
        ({"shop_name": "x" * 81}, "invalid_shop_name"),
        ({"shop_name": 42}, "invalid_shop_name"),
        ({"shop_name": "Shop\u200bName"}, "invalid_shop_name"),
        ({"address": ""}, "invalid_address"),
        ({"address": "y" * 201}, "invalid_address"),
        ({"lat": 91}, "invalid_location"),
        ({"lng": -181}, "invalid_location"),
        ({"lat": "12.97"}, "invalid_location"),
        ({"lat": True}, "invalid_location"),
        ({"lng": None}, "invalid_location"),
    ],
)
def test_bad_input_is_rejected_and_nothing_saved(env, change, error):
    status, body = _call("POST", "/v1/kiosks/me", {**SHOP, **change})
    assert status == 400 and body["error"] == error
    assert env.puts == [] and _item() is None


def test_whitespace_is_tidied(env):
    status, body = _call("POST", "/v1/kiosks/me", {**SHOP, "shop_name": "  Test \n Print   Shop ", "address": "12\tMG Road"})
    assert status == 200
    assert body["shop_name"] == "Test Print Shop" and body["address"] == "12 MG Road"


def test_location_service_failure_saves_nothing(env):
    env.error = ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "PutGeofence")
    status, body = _call("POST", "/v1/kiosks/me", SHOP)
    assert status == 503 and body["error"] == "location_unavailable"
    assert _item() is None


def test_no_collection_configured(env, monkeypatch):
    monkeypatch.delenv("GEOFENCE_COLLECTION")
    status, body = _call("POST", "/v1/kiosks/me", SHOP)
    assert status == 503 and env.puts == []


def test_shop_coordinates_are_never_logged(env, caplog):
    caplog.set_level(logging.DEBUG, logger="api_fn")
    _call("POST", "/v1/kiosks/me", SHOP)
    ours = [r.getMessage() for r in caplog.records if r.name.startswith("api_fn")]
    assert ours, "the registration is logged (without details)"
    text = "\n".join(ours)
    assert "12.9756" not in text and "77.605" not in text and "MG Road" not in text


def test_registered_shop_is_used_by_the_location_check(env):
    """End to end: a shop registers, a session is paired to its kiosk, the phone checks location."""
    _call("POST", "/v1/kiosks/me", SHOP)
    boto3.resource("dynamodb", region_name=REGION).Table(TABLE).put_item(
        Item={
            "pk": "SESSION#sess-1",
            "sk": "META",
            "session_id": "sess-1",
            "owner_id": OTHER_SUB,
            "status": "PENDING",
            "max_prints": 1,
            "print_count": 0,
            "expires_at": int(time.time()) + 60,
            "paired_kiosk_id": SHOP_SUB,
        }
    )
    path = "/v1/sessions/sess-1/location"
    near = _call("POST", path, {"lat": 12.9760, "lng": 77.6050}, sub=OTHER_SUB, path_params={"session_id": "sess-1"})
    far = _call("POST", path, {"lat": 12.9900, "lng": 77.6050}, sub=OTHER_SUB, path_params={"session_id": "sess-1"})
    assert near[0] == 200 and near[1]["status"] == "VERIFIED"
    assert far[0] == 200 and far[1]["status"] == "TOO_FAR"
