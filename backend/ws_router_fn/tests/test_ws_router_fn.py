"""Unit tests for WsRouterFn using moto DynamoDB and mocked ApiGatewayManagementApi."""

import json
import os
import sys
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


@pytest.fixture
def ws_env(monkeypatch):
    with mock_aws():
        region = "ap-south-1"
        monkeypatch.setenv("AWS_DEFAULT_REGION", region)
        monkeypatch.setenv("TABLE_NAME", "zerotrace-ws-test")
        ws_handler._DDB_RESOURCE = None

        ddb = boto3.client("dynamodb", region_name=region)
        ddb.create_table(
            TableName="zerotrace-ws-test",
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


def _ws_event(
    route_key: str,
    connection_id: str,
    body=None,
    query_params=None,
):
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


def test_connect_and_disconnect_mapping(ws_env):
    ddb, _ = ws_env
    res_conn = ws_handler.lambda_handler(
        _ws_event(
            "$connect",
            "conn-owner-1",
            query_params={
                "session_id": "sess-1",
                "role": "owner",
                "user_id": "user-123",
            },
        ),
        None,
    )
    assert res_conn["statusCode"] == 200

    conn_item = ddb.get_item(
        TableName="zerotrace-ws-test",
        Key={"pk": {"S": "CONN#conn-owner-1"}, "sk": {"S": "META"}},
    ).get("Item")
    assert conn_item is not None
    assert conn_item["session_id"]["S"] == "sess-1"
    assert conn_item["role"]["S"] == "owner"

    sess_conn_item = ddb.get_item(
        TableName="zerotrace-ws-test",
        Key={"pk": {"S": "SESSION#sess-1"}, "sk": {"S": "CONN#conn-owner-1"}},
    ).get("Item")
    assert sess_conn_item is not None

    res_disc = ws_handler.lambda_handler(
        _ws_event("$disconnect", "conn-owner-1"), None
    )
    assert res_disc["statusCode"] == 200

    assert (
        ddb.get_item(
            TableName="zerotrace-ws-test",
            Key={"pk": {"S": "CONN#conn-owner-1"}, "sk": {"S": "META"}},
        ).get("Item")
        is None
    )
    assert (
        ddb.get_item(
            TableName="zerotrace-ws-test",
            Key={"pk": {"S": "SESSION#sess-1"}, "sk": {"S": "CONN#conn-owner-1"}},
        ).get("Item")
        is None
    )


def test_pair_approve_key_relay_in_memory_only_and_wipe_attestation(ws_env):
    ddb, mgmt_mock = ws_env

    # Pre-seed SESSION#sess-1 META item to verify wipe-attestation updates it
    ddb.put_item(
        TableName="zerotrace-ws-test",
        Item={
            "pk": {"S": "SESSION#sess-1"},
            "sk": {"S": "META"},
            "status": {"S": "CONSUMED"},
        },
    )

    # Connect owner and kiosk
    ws_handler.lambda_handler(
        _ws_event(
            "$connect",
            "conn-owner",
            query_params={"session_id": "sess-1", "role": "owner", "user_id": "u1"},
        ),
        None,
    )
    ws_handler.lambda_handler(
        _ws_event(
            "$connect",
            "conn-kiosk",
            query_params={"role": "kiosk", "user_id": "kiosk-01"},
        ),
        None,
    )

    # Pair kiosk into sess-1
    pair_res = ws_handler.lambda_handler(
        _ws_event(
            "pair",
            "conn-kiosk",
            body={
                "action": "pair",
                "session_id": "sess-1",
                "code": "ZT9K2M4P",
                "kiosk_id": "kiosk-01",
            },
        ),
        None,
    )
    assert pair_res["statusCode"] == 200
    assert json.loads(pair_res["body"])["pushed"] == 2

    # Owner sends approve
    approve_res = ws_handler.lambda_handler(
        _ws_event(
            "approve",
            "conn-owner",
            body={"action": "approve", "session_id": "sess-1", "owner_id": "u1"},
        ),
        None,
    )
    assert approve_res["statusCode"] == 200
    last_call = mgmt_mock.post_to_connection.call_args.kwargs
    assert last_call["ConnectionId"] == "conn-kiosk"
    assert json.loads(last_call["Data"].decode("utf-8")) == {
        "event": "session.approved",
        "session_id": "sess-1",
    }

    # Owner sends key-relay -> pushed to kiosk ONLY, NEVER persisted in DDB
    ephemeral_wrapped_b64 = "WRAPPED_KEY_MATERIAL_NEVER_PERSIST"
    test_nonce_hex = "aabbccddeeff001122334455"
    relay_res = ws_handler.lambda_handler(
        _ws_event(
            "key-relay",
            "conn-owner",
            body={
                "action": "key-relay",
                "session_id": "sess-1",
                "wrapped_key_b64": ephemeral_wrapped_b64,
                "nonce_hex": test_nonce_hex,
            },
        ),
        None,
    )
    assert relay_res["statusCode"] == 200
    relay_call = mgmt_mock.post_to_connection.call_args.kwargs
    assert relay_call["ConnectionId"] == "conn-kiosk"
    assert json.loads(relay_call["Data"].decode("utf-8")) == {
        "event": "key.relayed",
        "session_id": "sess-1",
        "wrapped_key_b64": ephemeral_wrapped_b64,
        "nonce_hex": test_nonce_hex,
    }

    # Scan entire DDB table to prove key material was NEVER persisted
    all_items = ddb.scan(TableName="zerotrace-ws-test").get("Items", [])
    serialized = json.dumps(all_items)
    assert ephemeral_wrapped_b64 not in serialized
    assert test_nonce_hex not in serialized

    # Kiosk sends wipe-attestation -> updates SESSION#sess-1 META to WIPED and pushes to owner
    wipe_res = ws_handler.lambda_handler(
        _ws_event(
            "wipe-attestation",
            "conn-kiosk",
            body={
                "action": "wipe-attestation",
                "session_id": "sess-1",
                "kiosk_id": "kiosk-01",
                "wiped_bytes": 1024,
                "verified_zero": True,
                "sha256_hex": "deadbeef",
            },
        ),
        None,
    )
    assert wipe_res["statusCode"] == 200
    wipe_call = mgmt_mock.post_to_connection.call_args.kwargs
    assert wipe_call["ConnectionId"] == "conn-owner"
    assert json.loads(wipe_call["Data"].decode("utf-8")) == {
        "event": "wipe.attested",
        "session_id": "sess-1",
        "kiosk_id": "kiosk-01",
        "wiped_bytes": 1024,
        "verified_zero": True,
        "sha256_hex": "deadbeef",
    }

    session_meta = ddb.get_item(
        TableName="zerotrace-ws-test",
        Key={"pk": {"S": "SESSION#sess-1"}, "sk": {"S": "META"}},
    )["Item"]
    assert session_meta["status"]["S"] == "WIPED"
    assert session_meta["verified_zero"]["BOOL"] is True


def test_stale_connection_cleaned_up_on_gone_exception(ws_env):
    ddb, mgmt_mock = ws_env
    ws_handler.lambda_handler(
        _ws_event(
            "$connect",
            "conn-stale",
            query_params={"session_id": "sess-2", "role": "kiosk", "user_id": "k1"},
        ),
        None,
    )
    ws_handler.lambda_handler(
        _ws_event(
            "$connect",
            "conn-owner-2",
            query_params={"session_id": "sess-2", "role": "owner", "user_id": "u2"},
        ),
        None,
    )

    mgmt_mock.post_to_connection.side_effect = ClientError(
        {
            "Error": {"Code": "GoneException", "Message": "Gone"},
            "ResponseMetadata": {"HTTPStatusCode": 410},
        },
        "PostToConnection",
    )

    res = ws_handler.lambda_handler(
        _ws_event(
            "approve",
            "conn-owner-2",
            body={"action": "approve", "session_id": "sess-2", "owner_id": "u2"},
        ),
        None,
    )
    assert res["statusCode"] == 200
    assert json.loads(res["body"])["pushed"] == 0
    # Stale connection should be removed from DDB
    assert (
        ddb.get_item(
            TableName="zerotrace-ws-test",
            Key={"pk": {"S": "CONN#conn-stale"}, "sk": {"S": "META"}},
        ).get("Item")
        is None
    )
