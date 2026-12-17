"""Authentication helper supporting Cognito JWT claims and Slip Rule dev auth."""

import os
from typing import Any, Mapping, Optional


def is_dev_auth_enabled() -> bool:
    """Return True only when ALLOW_DEV_AUTH env var is explicitly 'true'."""
    return os.environ.get("ALLOW_DEV_AUTH", "").strip().lower() == "true"


def get_header_case_insensitive(
    headers: Optional[Mapping[str, str]], name: str
) -> Optional[str]:
    """Fetch a header value regardless of key casing."""
    if not headers:
        return None
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target and isinstance(value, str):
            stripped = value.strip()
            if stripped:
                return stripped
    return None


def extract_caller_id(event: Mapping[str, Any]) -> Optional[str]:
    """Extract authenticated caller identity from Cognito JWT claims or dev header.

    Cognito JWT claims populated by API Gateway HTTP API v2 authorizer take
    precedence. When ALLOW_DEV_AUTH=true, X-ZeroTrace-Dev-Auth is accepted as
    a pre-authorized Slip Rule fallback. When ALLOW_DEV_AUTH is unset or false,
    X-ZeroTrace-Dev-Auth is ignored.
    """
    request_ctx = event.get("requestContext") or {}
    authorizer = request_ctx.get("authorizer") or {}
    jwt_block = authorizer.get("jwt") or {}
    claims = jwt_block.get("claims") or {}

    for claim_key in ("sub", "cognito:username", "username", "email"):
        val = claims.get(claim_key)
        if isinstance(val, str) and val.strip():
            return val.strip()

    if is_dev_auth_enabled():
        dev_user = get_header_case_insensitive(
            event.get("headers"), "x-zerotrace-dev-auth"
        )
        if dev_user:
            return dev_user

    return None
