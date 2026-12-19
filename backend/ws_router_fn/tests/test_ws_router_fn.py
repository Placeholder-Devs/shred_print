"""Unit tests for WsRouterFn using moto DynamoDB and mocked ApiGatewayManagementApi."""

import base64
import json
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

BACKEND_DIR = str(Path(__file__).resolve().parents[2])
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from ws_router_fn import handler as ws_handler  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
KWRAP_VECTOR = json.loads((REPO_ROOT / "docs" / "kwrap_test_vector.json").read_text())
TABLE = "zerotrace-ws-test"
CODE = "ZT9K2M4P"


@pytest.fixture
def ws_env(monkeypatch):
    with mock_aws():
        region = "ap-south-1"
        monkeypatch.setenv("AWS_DEFAULT_REGION", region)
        monkeypatch.setenv("TABLE_NAME", TABLE)
        # Routing tests run in dev mode (self-asserted user_id); Cognito-mode
        # identity is covered by the test_cognito_* tests below.
        monkeypatch.setenv("ALLOW_DEV_AUTH", "true")
        ws_handler._DDB_RESOURCE = None

        ddb = boto3.client("dynamodb", region_name=region)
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

        mgmt_mock = MagicMock()
        monkeypatch.setattr(ws_handler, "_get_mgmt_client", lambda _event: mgmt_mock)
        yield ddb, mgmt_mock


def _seed_session(ddb, session_id="sess-1", owner="u1", status="PENDING", approved=False, code=CODE, ttl=300):
    expires_at = int(time.time()) + ttl
    ddb.put_item(
        TableName=TABLE,
        Item={
            "pk": {"S": f"SESSION#{session_id}"},
            "sk": {"S": "META"},
            "session_id": {"S": session_id},
            "code": {"S": code},
            "owner_id": {"S": owner},
            "status": {"S": status},
            "owner_approved": {"BOOL": approved},
            "expires_at": {"N": str(expires_at)},
        },
    )
    ddb.put_item(
        TableName=TABLE,
        Item={
            "pk": {"S": f"CODE#{code}"},
            "sk": {"S": "SESSION"},
            "session_id": {"S": session_id},
            "expires_at": {"N": str(expires_at)},
        },
    )


def _set_status(ddb, session_id, status, approved):
    ddb.update_item(
        TableName=TABLE,
        Key={"pk": {"S": f"SESSION#{session_id}"}, "sk": {"S": "META"}},
        UpdateExpression="SET #s = :s, owner_approved = :a",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":s": {"S": status}, ":a": {"BOOL": approved}},
    )


def _ws_event(route_key, connection_id, body=None, query_params=None):
    return {
        "requestContext": {
            "routeKey": route_key,
            "connectionId": connection_id,
            "domainName": "example.execute-api.ap-south-1.amazonaws.com",
            "stage": "prod",
        },
        "queryStringParameters": query_params,
        "body": json.dumps(body) if body is not None else None,
    }


def _call(route, conn, body=None, qp=None):
    return ws_handler.lambda_handler(_ws_event(route, conn, body, qp), None)


def _connect_owner(conn="conn-owner", session_id="sess-1", user_id="u1"):
    return _call("$connect", conn, qp={"session_id": session_id, "role": "owner", "user_id": user_id})


def _connect_kiosk(conn="conn-kiosk", kiosk_id="kiosk-01"):
    return _call("$connect", conn, qp={"role": "kiosk", "user_id": kiosk_id})


def _pair(conn="conn-kiosk", code=CODE, kiosk_id="kiosk-01"):
    return _call("pair", conn, {"action": "pair", "code": code, "kiosk_id": kiosk_id})


def _last_push(mgmt_mock):
    call = mgmt_mock.post_to_connection.call_args.kwargs
    return call["ConnectionId"], json.loads(call["Data"].decode("utf-8"))


def test_connect_and_disconnect_mapping(ws_env):
    ddb, _ = ws_env
    _seed_session(ddb, owner="user-123")
    assert _connect_owner("conn-owner-1", user_id="user-123")["statusCode"] == 200

    conn_item = ddb.get_item(TableName=TABLE, Key={"pk": {"S": "CONN#conn-owner-1"}, "sk": {"S": "META"}}).get("Item")
    assert conn_item["session_id"]["S"] == "sess-1"
    assert conn_item["role"]["S"] == "owner"
    assert ddb.get_item(
        TableName=TABLE, Key={"pk": {"S": "SESSION#sess-1"}, "sk": {"S": "CONN#conn-owner-1"}}
    ).get("Item")

    assert _call("$disconnect", "conn-owner-1")["statusCode"] == 200
    assert ddb.get_item(TableName=TABLE, Key={"pk": {"S": "CONN#conn-owner-1"}, "sk": {"S": "META"}}).get("Item") is None
    assert (
        ddb.get_item(TableName=TABLE, Key={"pk": {"S": "SESSION#sess-1"}, "sk": {"S": "CONN#conn-owner-1"}}).get("Item")
        is None
    )


def test_connect_rejects_bad_role_and_non_owner(ws_env):
    ddb, _ = ws_env
    _seed_session(ddb, owner="u1")
    assert _call("$connect", "c1", qp={"session_id": "sess-1", "role": "admin", "user_id": "u1"})["statusCode"] == 403
    assert _connect_owner("c2", user_id="attacker")["statusCode"] == 403
    assert _connect_owner("c3", session_id="no-such-session")["statusCode"] == 403
    # Kiosks cannot attach to a session at connect time, even if they name one.
    _call("$connect", "c4", qp={"session_id": "sess-1", "role": "kiosk", "user_id": "k"})
    item = ddb.get_item(TableName=TABLE, Key={"pk": {"S": "CONN#c4"}, "sk": {"S": "META"}})["Item"]
    assert item["session_id"]["S"] == ""


def test_full_zero_knowledge_relay_flow(ws_env):
    ddb, mgmt_mock = ws_env
    _seed_session(ddb)
    _connect_owner()
    _connect_kiosk()

    # 1. Kiosk pairs with the code; both sides are told the session_id.
    pair_res = _pair()
    assert pair_res["statusCode"] == 200
    assert json.loads(pair_res["body"])["pushed"] == 2
    assert _last_push(mgmt_mock)[1] == {"event": "session.paired", "session_id": "sess-1", "kiosk_id": "kiosk-01"}

    # 2. Kiosk sends pk_kiosk + printer class -> owner only.
    pk_b64 = KWRAP_VECTOR["pk_kiosk_b64"]
    res = _call(
        "kiosk-pubkey",
        "conn-kiosk",
        {"action": "kiosk-pubkey", "pk_kiosk_b64": pk_b64, "printer_class": "Direct RAM-Only IPP", "printer_name": "HP M404"},
    )
    assert res["statusCode"] == 200
    target, payload = _last_push(mgmt_mock)
    assert target == "conn-owner"
    assert payload["event"] == "kiosk.pubkey"
    assert payload["pk_kiosk_b64"] == pk_b64
    assert payload["printer_class"] == "Direct RAM-Only IPP"

    # 3. Key relay before HTTP approval is refused.
    blob_b64 = KWRAP_VECTOR["wrapped_key_b64"]
    early = _call("key-relay", "conn-owner", {"action": "key-relay", "session_id": "sess-1", "wrapped_key_b64": blob_b64})
    assert early["statusCode"] == 409

    # 4. Owner approves (HTTP sets APPROVED) and relays the KWRAP-v1 blob -> paired kiosk only.
    _set_status(ddb, "sess-1", "APPROVED", True)
    approve_res = _call("approve", "conn-owner", {"action": "approve", "session_id": "sess-1"})
    assert approve_res["statusCode"] == 200
    assert _last_push(mgmt_mock) == ("conn-kiosk", {"event": "session.approved", "session_id": "sess-1"})

    relay = _call("key-relay", "conn-owner", {"action": "key-relay", "session_id": "sess-1", "wrapped_key_b64": blob_b64})
    assert relay["statusCode"] == 200
    assert _last_push(mgmt_mock) == (
        "conn-kiosk",
        {"event": "key.relayed", "session_id": "sess-1", "wrapped_key_b64": blob_b64},
    )

    # Key material must NEVER be persisted.
    serialized = json.dumps(ddb.scan(TableName=TABLE).get("Items", []))
    assert blob_b64 not in serialized
    assert pk_b64 not in serialized

    # 5. Kiosk wipe attestation -> stored as edge_attested, pushed to owner.
    _set_status(ddb, "sess-1", "CONSUMED", True)
    wipe = _call(
        "wipe-attestation",
        "conn-kiosk",
        {
            "action": "wipe-attestation",
            "session_id": "sess-1",
            "wiped_bytes": 1024,
            "verified_zero": True,
            "key_pinned": True,
            "buffer_pinned": False,
            "sha256_hex": "deadbeef",
        },
    )
    assert wipe["statusCode"] == 200
    target, payload = _last_push(mgmt_mock)
    assert target == "conn-owner"
    assert payload == {
        "event": "wipe.attested",
        "session_id": "sess-1",
        "kiosk_id": "kiosk-01",
        "wiped_bytes": 1024,
        "verified_zero": True,
        "key_pinned": True,
        "buffer_pinned": False,
        "sha256_hex": "deadbeef",
    }
    meta = ddb.get_item(TableName=TABLE, Key={"pk": {"S": "SESSION#sess-1"}, "sk": {"S": "META"}})["Item"]
    assert meta["status"]["S"] == "WIPED"
    ea = meta["edge_attested"]["M"]
    assert ea["kiosk_wipe_reported"]["BOOL"] is True
    assert ea["key_pinned"]["BOOL"] is True
    assert ea["buffer_pinned"]["BOOL"] is False
    assert "deadbeef" not in json.dumps(meta), "plaintext hash must not be stored"


def test_pairing_rules(ws_env):
    ddb, _ = ws_env
    _seed_session(ddb)
    _connect_owner()
    _connect_kiosk("conn-k1", "kiosk-01")
    _connect_kiosk("conn-k2", "kiosk-02")

    assert _pair("conn-k1", code="ZT000000")["statusCode"] == 404
    # Owners cannot pair as a kiosk.
    assert _call("pair", "conn-owner", {"action": "pair", "code": CODE})["statusCode"] == 403
    # Unknown connection ids are rejected.
    assert _pair("conn-ghost")["statusCode"] == 403

    assert _pair("conn-k1", kiosk_id="kiosk-01")["statusCode"] == 200
    # A second kiosk holding the code cannot hijack the session.
    assert _pair("conn-k2", kiosk_id="kiosk-02")["statusCode"] == 409

    # After the paired kiosk drops, a kiosk may pair again.
    _call("$disconnect", "conn-k1")
    assert _pair("conn-k2", kiosk_id="kiosk-02")["statusCode"] == 200

    # Denied sessions cannot be paired.
    _seed_session(ddb, session_id="sess-d", status="DENIED", code="ZTDENIED")
    _connect_kiosk("conn-k3", "kiosk-03")
    assert _pair("conn-k3", code="ZTDENIED", kiosk_id="kiosk-03")["statusCode"] == 410


def test_role_and_payload_enforcement(ws_env):
    ddb, mgmt_mock = ws_env
    _seed_session(ddb, status="APPROVED", approved=True)
    _connect_owner()
    _connect_kiosk("conn-kiosk", "kiosk-01")
    _connect_kiosk("conn-other", "kiosk-02")
    _pair("conn-kiosk")
    mgmt_mock.post_to_connection.reset_mock()

    blob_b64 = KWRAP_VECTOR["wrapped_key_b64"]
    # A kiosk cannot relay keys; an unpaired kiosk cannot send pubkeys or attestations.
    assert _call("key-relay", "conn-kiosk", {"action": "key-relay", "wrapped_key_b64": blob_b64})["statusCode"] == 403
    assert (
        _call("kiosk-pubkey", "conn-other", {"action": "kiosk-pubkey", "pk_kiosk_b64": KWRAP_VECTOR["pk_kiosk_b64"], "printer_class": "Unknown"})[
            "statusCode"
        ]
        == 403
    )
    assert _call("wipe-attestation", "conn-other", {"action": "wipe-attestation", "verified_zero": True})["statusCode"] == 403
    # Owner cannot forge a kiosk wipe attestation.
    assert _call("wipe-attestation", "conn-owner", {"action": "wipe-attestation", "verified_zero": True})["statusCode"] == 403

    # Malformed payloads.
    bad_pk = base64.b64encode(b"\x01" * 31).decode()
    assert _call("kiosk-pubkey", "conn-kiosk", {"action": "kiosk-pubkey", "pk_kiosk_b64": bad_pk, "printer_class": "Unknown"})["statusCode"] == 400
    assert (
        _call("kiosk-pubkey", "conn-kiosk", {"action": "kiosk-pubkey", "pk_kiosk_b64": KWRAP_VECTOR["pk_kiosk_b64"], "printer_class": "Print to PDF"})[
            "statusCode"
        ]
        == 400
    )
    not_kwrap = base64.b64encode(b"\x02" + b"\x00" * 92).decode()
    assert _call("key-relay", "conn-owner", {"action": "key-relay", "wrapped_key_b64": not_kwrap})["statusCode"] == 400
    assert _call("key-relay", "conn-owner", {"action": "key-relay", "wrapped_key_b64": "WRAPPED!!"})["statusCode"] == 400

    # Nothing was relayed by any rejected call.
    assert mgmt_mock.post_to_connection.call_count == 0


def test_wipe_attestation_cannot_overwrite_denied_session(ws_env):
    ddb, _ = ws_env
    _seed_session(ddb)
    _connect_kiosk()
    _pair()
    _set_status(ddb, "sess-1", "DENIED", False)
    res = _call("wipe-attestation", "conn-kiosk", {"action": "wipe-attestation", "verified_zero": True})
    assert res["statusCode"] == 409
    meta = ddb.get_item(TableName=TABLE, Key={"pk": {"S": "SESSION#sess-1"}, "sk": {"S": "META"}})["Item"]
    assert meta["status"]["S"] == "DENIED"


def test_stale_connection_cleaned_up_on_gone_exception(ws_env):
    ddb, mgmt_mock = ws_env
    _seed_session(ddb, owner="u2")
    _connect_owner("conn-owner-2", user_id="u2")
    _connect_kiosk("conn-stale", "k1")
    _pair("conn-stale", kiosk_id="k1")

    mgmt_mock.post_to_connection.side_effect = ClientError(
        {
            "Error": {"Code": "GoneException", "Message": "Gone"},
            "ResponseMetadata": {"HTTPStatusCode": 410},
        },
        "PostToConnection",
    )

    res = _call("approve", "conn-owner-2", {"action": "approve", "session_id": "sess-1"})
    assert res["statusCode"] == 200
    assert json.loads(res["body"])["pushed"] == 0
    assert ddb.get_item(TableName=TABLE, Key={"pk": {"S": "CONN#conn-stale"}, "sk": {"S": "META"}}).get("Item") is None


def test_kiosk_cannot_pair_as_another_kiosk(ws_env):
    ddb, _ = ws_env
    _seed_session(ddb)
    _connect_kiosk("conn-kiosk", "kiosk-01")
    res = _pair("conn-kiosk", kiosk_id="kiosk-99")
    assert res["statusCode"] == 403
    assert json.loads(res["body"])["error"] == "wrong_identity"
    assert _pair("conn-kiosk", kiosk_id="kiosk-01")["statusCode"] == 200


# --- Cognito mode (ALLOW_DEV_AUTH != "true") -------------------------------------

POOL_ID = "ap-south-1_TestPool"
CLIENT_ID = "test-client-id"


def _fake_jwt(claims):
    def seg(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{seg({'alg': 'RS256', 'kid': 'k'})}.{seg(claims)}.sig"


def _access_token(sub, iss_pool=POOL_ID, client_id=CLIENT_ID, token_use="access"):
    return _fake_jwt(
        {
            "sub": sub,
            "iss": f"https://cognito-idp.ap-south-1.amazonaws.com/{iss_pool}",
            "client_id": client_id,
            "token_use": token_use,
        }
    )


@pytest.fixture
def cognito_env(ws_env, monkeypatch):
    """Cognito mode with GetUser mocked: tokens listed in `valid` are accepted."""
    monkeypatch.setenv("ALLOW_DEV_AUTH", "false")
    monkeypatch.setenv("USER_POOL_ID", POOL_ID)
    monkeypatch.setenv("USER_POOL_CLIENT_ID", CLIENT_ID)
    valid = {}

    def get_user(AccessToken):
        if AccessToken not in valid:
            raise ClientError({"Error": {"Code": "NotAuthorizedException"}}, "GetUser")
        return {"UserAttributes": [{"Name": "sub", "Value": valid[AccessToken]}]}

    cognito = MagicMock()
    cognito.get_user.side_effect = get_user
    monkeypatch.setattr(ws_handler, "_get_cognito_client", lambda: cognito)
    yield ws_env, valid


def test_cognito_connect_requires_valid_token(cognito_env):
    (ddb, _), valid = cognito_env
    _seed_session(ddb, owner="owner-sub")
    good = _access_token("owner-sub")
    valid[good] = "owner-sub"

    # Self-asserted user_id alone is no longer enough.
    assert _connect_owner("c0", user_id="owner-sub")["statusCode"] == 401
    # Token not accepted by Cognito (forged / expired / revoked).
    forged = _access_token("owner-sub") + "x"
    assert _call("$connect", "c1", qp={"session_id": "sess-1", "role": "owner", "token": forged})["statusCode"] == 401
    # Token from another user pool, another app client, or an ID token.
    for bad in (
        _access_token("owner-sub", iss_pool="ap-south-1_Other"),
        _access_token("owner-sub", client_id="other-client"),
        _access_token("owner-sub", token_use="id"),
    ):
        valid[bad] = "owner-sub"
        assert _call("$connect", "c2", qp={"session_id": "sess-1", "role": "owner", "token": bad})["statusCode"] == 401
    # Valid token but a different user_id claimed.
    qp = {"session_id": "sess-1", "role": "owner", "token": good, "user_id": "someone-else"}
    assert _call("$connect", "c3", qp=qp)["statusCode"] == 403

    # Valid token: identity = token sub.
    assert _call("$connect", "c4", qp={"session_id": "sess-1", "role": "owner", "token": good})["statusCode"] == 200
    item = ddb.get_item(TableName=TABLE, Key={"pk": {"S": "CONN#c4"}, "sk": {"S": "META"}})["Item"]
    assert item["user_id"]["S"] == "owner-sub"


def test_cognito_non_owner_token_rejected_and_kiosk_pairs_as_itself(cognito_env):
    (ddb, _), valid = cognito_env
    _seed_session(ddb, owner="owner-sub")
    intruder = _access_token("intruder-sub")
    valid[intruder] = "intruder-sub"
    qp = {"session_id": "sess-1", "role": "owner", "token": intruder}
    assert _call("$connect", "c1", qp=qp)["statusCode"] == 403

    kiosk_tok = _access_token("kiosk-sub")
    valid[kiosk_tok] = "kiosk-sub"
    assert _call("$connect", "ck", qp={"role": "kiosk", "token": kiosk_tok})["statusCode"] == 200
    assert _pair("ck", kiosk_id="some-other-kiosk")["statusCode"] == 403
    res = _call("pair", "ck", {"action": "pair", "code": CODE})
    assert res["statusCode"] == 200
    meta = ddb.get_item(TableName=TABLE, Key={"pk": {"S": "SESSION#sess-1"}, "sk": {"S": "META"}})["Item"]
    assert meta["paired_kiosk_id"]["S"] == "kiosk-sub"


@pytest.mark.parametrize("tls_mode", ["ipps_pinned", "ipps_unpinned", "ipp_plaintext"])
def test_kiosk_pubkey_forwards_valid_printer_tls_mode(ws_env, tls_mode):
    ddb, mgmt_mock = ws_env
    _seed_session(ddb)
    _connect_owner()
    _connect_kiosk()
    _pair()
    mgmt_mock.post_to_connection.reset_mock()

    res = _call(
        "kiosk-pubkey",
        "conn-kiosk",
        {
            "action": "kiosk-pubkey",
            "pk_kiosk_b64": KWRAP_VECTOR["pk_kiosk_b64"],
            "printer_class": "Direct RAM-Only IPP",
            "printer_name": "HP M404",
            "printer_tls_mode": tls_mode,
        },
    )
    assert res["statusCode"] == 200
    target, payload = _last_push(mgmt_mock)
    assert target == "conn-owner"
    assert payload["event"] == "kiosk.pubkey"
    assert payload["printer_tls_mode"] == tls_mode


@pytest.mark.parametrize("omitted", [False, True])
def test_kiosk_pubkey_omits_printer_tls_mode_when_absent_or_none(ws_env, omitted):
    ddb, mgmt_mock = ws_env
    _seed_session(ddb)
    _connect_owner()
    _connect_kiosk()
    _pair()
    mgmt_mock.post_to_connection.reset_mock()

    msg = {
        "action": "kiosk-pubkey",
        "pk_kiosk_b64": KWRAP_VECTOR["pk_kiosk_b64"],
        "printer_class": "Direct RAM-Only IPP",
        "printer_name": "HP M404",
    }
    if omitted:
        msg["printer_tls_mode"] = None

    res = _call("kiosk-pubkey", "conn-kiosk", msg)
    assert res["statusCode"] == 200
    target, payload = _last_push(mgmt_mock)
    assert target == "conn-owner"
    assert "printer_tls_mode" not in payload


@pytest.mark.parametrize("bad_mode", ["", "tls", "ipps", "ipp_plain", 123, True, ["ipps_pinned"]])
def test_kiosk_pubkey_rejects_invalid_printer_tls_mode(ws_env, bad_mode):
    ddb, mgmt_mock = ws_env
    _seed_session(ddb)
    _connect_owner()
    _connect_kiosk()
    _pair()
    mgmt_mock.post_to_connection.reset_mock()

    res = _call(
        "kiosk-pubkey",
        "conn-kiosk",
        {
            "action": "kiosk-pubkey",
            "pk_kiosk_b64": KWRAP_VECTOR["pk_kiosk_b64"],
            "printer_class": "Direct RAM-Only IPP",
            "printer_tls_mode": bad_mode,
        },
    )
    assert res["statusCode"] == 400
    assert json.loads(res["body"])["error"] == "invalid_printer_tls_mode"
    assert mgmt_mock.post_to_connection.call_count == 0
