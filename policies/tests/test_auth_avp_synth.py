"""Isolated CDK v2 synthesis test for infra/constructs/auth_avp.py."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

cdk = pytest.importorskip("aws_cdk")
from aws_cdk import aws_iam as iam  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from infra.constructs.auth_avp import AuthAvpConstruct  # noqa: E402


def test_auth_avp_construct_synths_cleanly() -> None:
    """AuthAvpConstruct creates Cognito UserPool/Client + AVP Store/Policy with DESTROY."""
    app = cdk.App()
    stack = cdk.Stack(
        app,
        "TestAuthAvpStack",
        env=cdk.Environment(account="123456789012", region="ap-south-1"),
    )
    auth = AuthAvpConstruct(stack, "AuthAvp")
    role = iam.Role(
        stack,
        "DummyApiRole",
        assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
    )
    auth.grant_is_authorized(role)

    template = app.synth().get_stack_by_name("TestAuthAvpStack").template
    resources = template["Resources"]

    by_type: dict[str, list[dict]] = {}
    for res in resources.values():
        by_type.setdefault(res["Type"], []).append(res)

    assert len(by_type["AWS::Cognito::UserPool"]) == 1
    assert by_type["AWS::Cognito::UserPool"][0]["DeletionPolicy"] == "Delete"

    assert len(by_type["AWS::Cognito::UserPoolClient"]) == 1
    flows = set(by_type["AWS::Cognito::UserPoolClient"][0]["Properties"]["ExplicitAuthFlows"])
    assert {"ALLOW_USER_PASSWORD_AUTH", "ALLOW_USER_SRP_AUTH"}.issubset(flows)

    assert len(by_type["AWS::VerifiedPermissions::PolicyStore"]) == 1
    ps = by_type["AWS::VerifiedPermissions::PolicyStore"][0]
    assert ps["DeletionPolicy"] == "Delete"
    assert ps["Properties"]["ValidationSettings"] == {"Mode": "STRICT"}
    assert ps["Properties"]["DeletionProtection"] == {"Mode": "DISABLED"}

    assert len(by_type["AWS::VerifiedPermissions::Policy"]) == 1
    assert len(by_type["AWS::VerifiedPermissions::IdentitySource"]) == 1
    assert len(template.get("Outputs", {})) == 4
