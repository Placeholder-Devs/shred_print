"""Local Cedar policy test suite using the real Cedar engine (`cedarpy`).

Verifies `policies/pickup_policy.cedar` against `policies/schema.cedarschema.json`
for:
  - Schema & strict policy validation
  - 1 Allow evaluation (all 4 rules satisfied)
  - 4 distinct Deny evaluations (isolating each of the 4 Cedar rules)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import cedarpy
import pytest

POLICIES_DIR = Path(__file__).resolve().parents[1]
POLICY_PATH = POLICIES_DIR / "pickup_policy.cedar"
SCHEMA_PATH = POLICIES_DIR / "schema.cedarschema.json"

VALID_BASE_SESSION: dict[str, Any] = {
    "max_prints": 1,
    "print_count": 0,
    "owner_approved": True,
    "failed_attempts": 0,
    "max_attempts": 5,
    "expires_at": 1797500300,
}
VALID_NOW = 1797500000


def _load_policy_and_schema() -> tuple[str, dict[str, Any]]:
    policy_text = POLICY_PATH.read_text(encoding="utf-8")
    schema_dict = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return policy_text, schema_dict


def _evaluate_pickup(
    session_attrs: dict[str, Any],
    now: int,
    principal: str = 'ZeroTrace::Kiosk::"kiosk-01"',
) -> cedarpy.AuthzResult:
    policy_text, schema_dict = _load_policy_and_schema()
    entities = [
        {
            "uid": {"type": "ZeroTrace::Kiosk", "id": "kiosk-01"},
            "attrs": {},
            "parents": [],
        },
        {
            "uid": {"type": "ZeroTrace::User", "id": "user-123"},
            "attrs": {},
            "parents": [],
        },
        {
            "uid": {"type": "ZeroTrace::PrintSession", "id": "sess-123"},
            "attrs": session_attrs,
            "parents": [],
        },
    ]
    request = {
        "principal": principal,
        "action": 'ZeroTrace::Action::"PickupPrintJob"',
        "resource": 'ZeroTrace::PrintSession::"sess-123"',
        "context": {"now": now},
    }
    return cedarpy.is_authorized(
        request=request,
        policies=policy_text,
        entities=entities,
        schema=schema_dict,
    )


def test_policy_validates_against_schema() -> None:
    """Policy compiles and passes strict Cedar schema validation."""
    policy_text, schema_dict = _load_policy_and_schema()
    result = cedarpy.validate_policies(policy_text, schema_dict)
    assert result.validation_passed, f"Cedar validation failed: {result.errors}"
    assert result.errors == []


def test_allow_when_all_four_rules_satisfied() -> None:
    """Allow: single-print unused, owner approved, attempts below limit, before TTL."""
    result = _evaluate_pickup(dict(VALID_BASE_SESSION), now=VALID_NOW)
    assert result.diagnostics.errors == []
    assert result.decision == cedarpy.Decision.Allow


def test_deny_rule1_single_print_exhausted() -> None:
    """Deny (Rule 1): print_count == 1 violates single-print enforcement."""
    attrs = {**VALID_BASE_SESSION, "print_count": 1}
    result = _evaluate_pickup(attrs, now=VALID_NOW)
    assert result.diagnostics.errors == []
    assert result.decision == cedarpy.Decision.Deny


def test_deny_rule1_max_prints_not_one() -> None:
    """Deny (Rule 1): max_prints != 1 violates strict single-use invariant."""
    attrs = {**VALID_BASE_SESSION, "max_prints": 2, "print_count": 0}
    result = _evaluate_pickup(attrs, now=VALID_NOW)
    assert result.diagnostics.errors == []
    assert result.decision == cedarpy.Decision.Deny


def test_deny_rule2_owner_not_approved() -> None:
    """Deny (Rule 2): owner_approved == false blocks pickup."""
    attrs = {**VALID_BASE_SESSION, "owner_approved": False}
    result = _evaluate_pickup(attrs, now=VALID_NOW)
    assert result.diagnostics.errors == []
    assert result.decision == cedarpy.Decision.Deny


def test_deny_rule3_attempt_lockout_reached() -> None:
    """Deny (Rule 3): failed_attempts >= max_attempts enforces lockout."""
    attrs = {**VALID_BASE_SESSION, "failed_attempts": 5, "max_attempts": 5}
    result = _evaluate_pickup(attrs, now=VALID_NOW)
    assert result.diagnostics.errors == []
    assert result.decision == cedarpy.Decision.Deny


@pytest.mark.parametrize("now_offset", [0, 1])
def test_deny_rule4_ttl_expired(now_offset: int) -> None:
    """Deny (Rule 4): context.now >= resource.expires_at blocks expired session."""
    expired_now = VALID_BASE_SESSION["expires_at"] + now_offset
    result = _evaluate_pickup(dict(VALID_BASE_SESSION), now=expired_now)
    assert result.diagnostics.errors == []
    assert result.decision == cedarpy.Decision.Deny


if __name__ == "__main__":
    cases = [
        ("1. Allow (all 4 rules satisfied)", dict(VALID_BASE_SESSION), VALID_NOW, cedarpy.Decision.Allow),
        ("2. Deny Rule 1 (print_count == 1)", {**VALID_BASE_SESSION, "print_count": 1}, VALID_NOW, cedarpy.Decision.Deny),
        ("3. Deny Rule 2 (owner_approved == false)", {**VALID_BASE_SESSION, "owner_approved": False}, VALID_NOW, cedarpy.Decision.Deny),
        ("4. Deny Rule 3 (failed_attempts >= max_attempts)", {**VALID_BASE_SESSION, "failed_attempts": 5}, VALID_NOW, cedarpy.Decision.Deny),
        ("5. Deny Rule 4 (context.now >= expires_at)", dict(VALID_BASE_SESSION), VALID_BASE_SESSION["expires_at"], cedarpy.Decision.Deny),
    ]
    policy_text, schema_dict = _load_policy_and_schema()
    val = cedarpy.validate_policies(policy_text, schema_dict)
    assert val.validation_passed, f"Validation failed: {val.errors}"
    print(f"SCHEMA_VALIDATION=PASS errors={len(val.errors)}")
    for label, attrs, now_val, expected in cases:
        res = _evaluate_pickup(attrs, now=now_val)
        assert res.diagnostics.errors == [], f"{label} had errors: {res.diagnostics.errors}"
        assert res.decision == expected, f"{label}: expected {expected}, got {res.decision}"
        print(f"{label} -> {res.decision}")
