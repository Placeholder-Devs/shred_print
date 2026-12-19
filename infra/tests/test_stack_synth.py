"""CDK synth assertions for ZeroTraceStack (delta-spec guardrails)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

cdk = pytest.importorskip("aws_cdk")

REPO_ROOT = Path(__file__).resolve().parents[2]
for p in (str(REPO_ROOT), str(REPO_ROOT / "infra")):
    if p not in sys.path:
        sys.path.insert(0, p)

from zerotrace_stack import ZeroTraceStack  # noqa: E402


def _synth(context: dict | None = None) -> dict:
    app = cdk.App(context=context or {})
    ZeroTraceStack(
        app,
        "TestZeroTraceStack",
        env=cdk.Environment(account="123456789012", region="ap-south-1"),
    )
    return app.synth().get_stack_by_name("TestZeroTraceStack").template


def _of_type(template: dict, type_name: str) -> list[dict]:
    return [r for r in template["Resources"].values() if r["Type"] == type_name]


def _app_functions(template: dict) -> list[dict]:
    return [
        f
        for f in _of_type(template, "AWS::Lambda::Function")
        if f["Properties"].get("Handler", "").endswith(".lambda_handler")
        and f["Properties"]["Handler"].split(".")[0] in ("api_fn", "ws_router_fn")
    ]


def _route_keys(template: dict) -> set[str]:
    return {r["Properties"]["RouteKey"] for r in _of_type(template, "AWS::ApiGatewayV2::Route")}


def test_zipped_python_lambdas_no_ecr_no_reserved_concurrency() -> None:
    template = _synth()
    fns = _app_functions(template)
    assert len(fns) == 2
    for fn in fns:
        props = fn["Properties"]
        assert props["Runtime"] == "python3.12"
        assert props.get("PackageType", "Zip") == "Zip"
        assert "ImageUri" not in props.get("Code", {})
        assert "ReservedConcurrentExecutions" not in props
    assert not _of_type(template, "AWS::Lambda::Version"), "no provisioned concurrency"
    assert "ECR" not in json.dumps(template["Resources"]).upper().replace("SECRET", "")


def test_defaults_phone_only_vault_and_print_ttl() -> None:
    template = _synth()
    routes = _route_keys(template)
    assert "POST /v1/presign/vault" not in routes
    assert "POST /v1/presign/ephemeral" in routes
    assert "kiosk-pubkey" in routes

    api_env = next(
        f["Properties"]["Environment"]["Variables"]
        for f in _app_functions(template)
        if f["Properties"]["Handler"].startswith("api_fn")
    )
    assert api_env["DEFAULT_PRINT_TTL_SEC"] == "60"
    assert api_env["ENABLE_CLOUD_VAULT"] == "false"
    assert api_env["ALLOW_DEV_AUTH"] == "true"
    # Dev mode: no JWT authorizer on routes.
    assert not _of_type(template, "AWS::ApiGatewayV2::Authorizer")


def test_context_flags_enable_vault_ttl_and_jwt_authorizer() -> None:
    template = _synth({"printTtlSec": "45", "enableCloudVault": "true", "allow_dev_auth": "false"})
    assert "POST /v1/presign/vault" in _route_keys(template)

    authorizers = _of_type(template, "AWS::ApiGatewayV2::Authorizer")
    assert len(authorizers) == 1
    assert authorizers[0]["Properties"]["AuthorizerType"] == "JWT"

    for route in _of_type(template, "AWS::ApiGatewayV2::Route"):
        key = route["Properties"]["RouteKey"]
        if key.startswith(("GET ", "POST ")):
            if key == "GET /health":
                assert route["Properties"].get("AuthorizationType", "NONE") == "NONE"
            else:
                assert route["Properties"]["AuthorizationType"] == "JWT", key

    api_env = next(
        f["Properties"]["Environment"]["Variables"]
        for f in _app_functions(template)
        if f["Properties"]["Handler"].startswith("api_fn")
    )
    assert api_env["DEFAULT_PRINT_TTL_SEC"] == "45"
    assert api_env["ENABLE_CLOUD_VAULT"] == "true"


def test_auth_avp_logical_ids_unchanged() -> None:
    template = _synth()
    ids = template["Resources"].keys()
    assert any(i.startswith("AuthAvpUserPool") for i in ids)
    assert any(i.startswith("AuthAvpPolicyStore") for i in ids)


def _state_machine_definition(template: dict) -> dict:
    sm = _of_type(template, "AWS::StepFunctions::StateMachine")
    assert len(sm) == 1
    parts = sm[0]["Properties"]["DefinitionString"]["Fn::Join"][1]
    # CDK splices resource ARNs into JSON strings; stand in plain text for them.
    return json.loads("".join(p if isinstance(p, str) else "REF" for p in parts))


def test_shredder_workflow_wiring() -> None:
    template = _synth()
    sm = _of_type(template, "AWS::StepFunctions::StateMachine")[0]["Properties"]
    assert sm["StateMachineType"] == "STANDARD"

    states = _state_machine_definition(template)["States"]
    register = states["RegisterShredToken"]
    assert register["Resource"].endswith(":states:::lambda:invoke.waitForTaskToken")
    assert register["TimeoutSecondsPath"] == "$.wait_seconds"
    catches = {tuple(c["ErrorEquals"]): c["Next"] for c in register["Catch"]}
    assert catches[("States.Timeout",)] == "ReasonTimeout"
    assert catches[("States.ALL",)] == "WaitOutTtl"
    # Every path ends in the shred.
    assert states["ReasonFromSignal"]["Next"] == "Shred"
    assert states["ReasonTimeout"]["Next"] == "Shred"
    assert states["WaitOutTtl"]["Next"] == "ReasonTimeout"
    assert states["Shred"]["Next"] == "Shredded"
    assert any(r["ErrorEquals"] == ["States.ALL"] for r in states["Shred"]["Retry"])


def test_shredder_functions_and_stream_trigger() -> None:
    template = _synth()
    fns = {
        f["Properties"]["Handler"]: f["Properties"]
        for f in _of_type(template, "AWS::Lambda::Function")
        if "Handler" in f["Properties"]
    }
    for handler in ("shredder_fn.handler.lambda_handler", "shredder_fn.trigger.lambda_handler"):
        assert fns[handler]["Runtime"] == "python3.12"
        assert "ReservedConcurrentExecutions" not in fns[handler]
    assert "STATE_MACHINE_ARN" in fns["shredder_fn.trigger.lambda_handler"]["Environment"]["Variables"]

    table = _of_type(template, "AWS::DynamoDB::Table")[0]["Properties"]
    assert table["StreamSpecification"] == {"StreamViewType": "NEW_AND_OLD_IMAGES"}

    esm = _of_type(template, "AWS::Lambda::EventSourceMapping")
    assert len(esm) == 1
    props = esm[0]["Properties"]
    assert props["FunctionResponseTypes"] == ["ReportBatchItemFailures"]
    pattern = json.loads(props["FilterCriteria"]["Filters"][0]["Pattern"])
    assert pattern == {"dynamodb": {"Keys": {"pk": {"S": [{"prefix": "SESSION#"}]}, "sk": {"S": ["META"]}}}}

    # The shredder may only delete under ephemeral/, never vault/.
    policies = json.dumps(_of_type(template, "AWS::IAM::Policy"))
    assert "vault/" not in policies
    assert "ephemeral/*" in policies


def _kms_actions_by_handler(template: dict) -> dict[str, set[str]]:
    """Which KMS actions each Lambda's role may call."""
    role_actions: dict[str, set[str]] = {}
    for pol in _of_type(template, "AWS::IAM::Policy"):
        props = pol["Properties"]
        acts: set[str] = set()
        for st in props["PolicyDocument"]["Statement"]:
            a = st["Action"]
            acts.update(x for x in ([a] if isinstance(a, str) else a) if x.startswith("kms:"))
        for role in props.get("Roles", []):
            role_actions.setdefault(role["Ref"], set()).update(acts)
    out = {}
    for f in _of_type(template, "AWS::Lambda::Function"):
        props = f["Properties"]
        if "Handler" in props:
            out[props["Handler"]] = role_actions.get(props["Role"]["Fn::GetAtt"][0], set())
    return out


def test_receipt_signing_key_and_least_privilege() -> None:
    template = _synth()
    keys = _of_type(template, "AWS::KMS::Key")
    assert len(keys) == 1
    key = keys[0]
    assert key["Properties"]["KeySpec"] == "ECC_NIST_P256"
    assert key["Properties"]["KeyUsage"] == "SIGN_VERIFY"
    assert key["Properties"]["PendingWindowInDays"] == 7
    assert key["DeletionPolicy"] == "Delete"

    actions = _kms_actions_by_handler(template)
    assert actions["shredder_fn.handler.lambda_handler"] == {"kms:Sign"}
    assert actions["api_fn.handler.lambda_handler"] == {"kms:GetPublicKey"}
    assert actions["ws_router_fn.handler.lambda_handler"] == set()
    assert actions["shredder_fn.trigger.lambda_handler"] == set()

    fns = {f["Properties"]["Handler"]: f["Properties"] for f in _of_type(template, "AWS::Lambda::Function") if "Handler" in f["Properties"]}
    for handler in ("api_fn.handler.lambda_handler", "shredder_fn.handler.lambda_handler"):
        assert "RECEIPT_KEY_ID" in fns[handler]["Environment"]["Variables"]

    routes = _route_keys(template)
    assert "GET /v1/sessions/{session_id}/receipt" in routes
    assert "GET /v1/receipts/public-key" in routes


def test_http_api_cors_for_web_portal() -> None:
    api = _of_type(_synth(), "AWS::ApiGatewayV2::Api")
    cors = next(a["Properties"]["CorsConfiguration"] for a in api if a["Properties"].get("ProtocolType") == "HTTP")
    assert cors["AllowOrigins"] == ["http://localhost:8080"]
    assert set(cors["AllowMethods"]) == {"GET", "POST", "OPTIONS"}
    assert set(cors["AllowHeaders"]) == {"Authorization", "Content-Type"}

    api = _of_type(_synth({"portalOrigins": "http://localhost:8080, https://main.example.amplifyapp.com"}), "AWS::ApiGatewayV2::Api")
    cors = next(a["Properties"]["CorsConfiguration"] for a in api if a["Properties"].get("ProtocolType") == "HTTP")
    assert cors["AllowOrigins"] == ["http://localhost:8080", "https://main.example.amplifyapp.com"]
    ws = next(a for a in api if a["Properties"].get("ProtocolType") == "WEBSOCKET")
    assert "CorsConfiguration" not in ws["Properties"]
