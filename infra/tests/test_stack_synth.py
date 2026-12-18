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
