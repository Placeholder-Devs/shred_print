"""Cedar authorization for kiosk pickup, via Amazon Verified Permissions (AVP).

Before a kiosk consumes a print pass, ApiFn asks AVP ``IsAuthorized`` whether
``ZeroTrace::Action::"PickupPrintJob"`` is allowed. The policy is
``policies/pickup_policy.cedar``; ``infra/constructs/auth_avp.py`` deploys it to
the policy store, and the stack passes the store's ID to ApiFn as
``POLICY_STORE_ID`` (with the IAM grant to call ``IsAuthorized``).

Every pickup attempt, including a kiosk's retry after an error, goes through
this check.

Fail closed: if AVP cannot be reached, or answers anything other than ALLOW,
the pickup is refused and the print pass is not consumed. The only time the
check is skipped is local development with no policy store at all
(``ALLOW_DEV_AUTH=true`` and no ``POLICY_STORE_ID``, as in the moto unit tests).
"""

import json
import logging
import os
from typing import Any, Dict, Mapping, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from api_fn.auth import is_dev_auth_enabled

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

_NAMESPACE = "ZeroTrace"
_ACTION_ID = "PickupPrintJob"

# ApiFn has a 15 s timeout: keep AVP calls short so a slow AVP fails closed fast.
_AVP_CONFIG = Config(
    connect_timeout=2,
    read_timeout=3,
    retries={"max_attempts": 2, "mode": "standard"},
)

_AVP_CLIENT = None


def _get_avp_client():
    global _AVP_CLIENT
    if _AVP_CLIENT is None:
        _AVP_CLIENT = boto3.client("verifiedpermissions", config=_AVP_CONFIG)
    return _AVP_CLIENT


def _deny_response(status_code: int, code: str, message: str) -> Dict[str, Any]:
    # Same shape as handler._error_response (not imported, to avoid a circular import).
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps({"error": code, "message": message}),
    }


def build_pickup_request(
    policy_store_id: str,
    session_id: str,
    kiosk_id: str,
    item: Mapping[str, Any],
    now: int,
) -> Dict[str, Any]:
    """Build the AVP IsAuthorized request for one pickup attempt.

    The PrintSession attributes are exactly those in policies/schema.cedarschema.json
    (the policy store validates in STRICT mode). DynamoDB numbers arrive as Decimal,
    so they are converted to int.
    """
    resource = {"entityType": f"{_NAMESPACE}::PrintSession", "entityId": session_id}
    return {
        "policyStoreId": policy_store_id,
        "principal": {"entityType": f"{_NAMESPACE}::Kiosk", "entityId": kiosk_id},
        "action": {"actionType": f"{_NAMESPACE}::Action", "actionId": _ACTION_ID},
        "resource": resource,
        "context": {"contextMap": {"now": {"long": int(now)}}},
        "entities": {
            "entityList": [
                {
                    "identifier": resource,
                    "attributes": {
                        "max_prints": {"long": int(item["max_prints"])},
                        "print_count": {"long": int(item["print_count"])},
                        "owner_approved": {"boolean": item.get("owner_approved") is True},
                        "failed_attempts": {"long": int(item["failed_attempts"])},
                        "max_attempts": {"long": int(item["max_attempts"])},
                        "expires_at": {"long": int(item["expires_at"])},
                    },
                }
            ]
        },
    }


def authorize_pickup(
    session_id: str,
    kiosk_id: str,
    item: Mapping[str, Any],
    now: int,
) -> Optional[Dict[str, Any]]:
    """Ask Cedar (AVP) whether this kiosk may pick up this session now.

    Returns None when Cedar says ALLOW. Otherwise returns a ready-to-send 403
    API response; the caller must return it and must not consume the session.
    """
    policy_store_id = os.environ.get("POLICY_STORE_ID", "").strip()
    if not policy_store_id:
        if is_dev_auth_enabled():
            return None
        logger.error("POLICY_STORE_ID is not set; refusing pickup (fail closed)")
        return _deny_response(
            403, "policy_unavailable", "Authorization policy is not configured"
        )

    request = build_pickup_request(policy_store_id, session_id, kiosk_id, item, now)
    try:
        result = _get_avp_client().is_authorized(**request)
    except (ClientError, BotoCoreError) as exc:
        # Log only the error type: no request contents.
        logger.error("Cedar IsAuthorized failed (%s); refusing pickup", type(exc).__name__)
        return _deny_response(
            403, "policy_unavailable", "Authorization service unavailable; try again"
        )

    if result.get("decision") == "ALLOW":
        return None

    errors = result.get("errors") or []
    if errors:
        # Policy evaluation errors (e.g. schema mismatch) describe the policy, not user data.
        logger.warning(
            "Cedar denied pickup for session %s with %d evaluation error(s): %s",
            session_id,
            len(errors),
            [e.get("errorDescription") for e in errors],
        )
    return _deny_response(403, "policy_deny", "Cedar policy denied this pickup")
