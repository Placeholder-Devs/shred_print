"""Shop self-registration for kiosks (docs/TECHNICAL_REFERENCE.md §3, §4c).

POST /v1/kiosks/me  {"shop_name", "address", "lat", "lng"}
GET  /v1/kiosks/me  -> {"registered": bool, ...}

A shopkeeper signs up on the web portal and registers their shop. The kiosk ID
is ALWAYS the caller's verified Cognito sub (from the token), never a value in
the body, so nobody can register or move someone else's kiosk. The kiosk app
signs in with the same account, so its kiosk_id matches this registration.

Registering writes:
  - the 200 m circular geofence (GeofenceId = sub) that the location check reads,
  - a profile item pk=KIOSK#<sub>, sk=PROFILE with the shop name and address.

The location is self-reported by the shop (no admin approval yet): clients must
label it that way. Only shop details are stored: no owner phone, ID or similar.
Shop coordinates are business data, but they are still never logged.
"""

import json
import logging
import os
import time
import unicodedata
from decimal import Decimal
from typing import Any, Callable, Dict, Mapping, Optional

from botocore.exceptions import BotoCoreError, ClientError

from api_fn import location

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

RADIUS_M = 200
SHOP_NAME_MAX = 80
ADDRESS_MAX = 200
PROFILE_SK = "PROFILE"


def _json(status_code: int, payload: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(payload),
    }


def _error(status_code: int, code: str, message: str) -> Dict[str, Any]:
    return _json(status_code, {"error": code, "message": message})


def _clean_text(value: Any, max_len: int) -> Optional[str]:
    """Trimmed single-line text of 1..max_len characters, or None if invalid."""
    if not isinstance(value, str):
        return None
    text = " ".join(value.split())  # collapse newlines/tabs/runs of spaces
    if not text or len(text) > max_len:
        return None
    if any(unicodedata.category(ch).startswith("C") for ch in text):
        return None  # control/format characters
    return text


def _profile_key(kiosk_id: str) -> Dict[str, str]:
    return {"pk": f"KIOSK#{kiosk_id}", "sk": PROFILE_SK}


def _view(item: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "registered": True,
        "kiosk_id": item["kiosk_id"],
        "shop_name": item["shop_name"],
        "address": item["address"],
        "lat": float(item["lat"]),
        "lng": float(item["lng"]),
        "radius_m": int(item["radius_m"]),
        "location_source": "SELF_REPORTED",
        "registered_at": int(item["registered_at"]),
        "updated_at": int(item["updated_at"]),
    }


def handle_get_shop(
    caller_id: str,
    get_table: Callable[[], Any],
    is_safe_segment: Callable[[str], bool],
) -> Dict[str, Any]:
    if not is_safe_segment(caller_id):
        return _error(400, "invalid_kiosk_id", "This account cannot register a kiosk")
    item = get_table().get_item(Key=_profile_key(caller_id), ConsistentRead=True).get("Item")
    if not item:
        return _json(200, {"registered": False, "kiosk_id": caller_id, "radius_m": RADIUS_M})
    return _json(200, _view(item))


def handle_register_shop(
    body: Mapping[str, Any],
    caller_id: str,
    get_table: Callable[[], Any],
    is_safe_segment: Callable[[str], bool],
) -> Dict[str, Any]:
    if not is_safe_segment(caller_id):
        return _error(400, "invalid_kiosk_id", "This account cannot register a kiosk")
    if body.get("kiosk_id") not in (None, caller_id):
        return _error(403, "wrong_identity", "A shop can only be registered for the signed-in account")

    shop_name = _clean_text(body.get("shop_name"), SHOP_NAME_MAX)
    if shop_name is None:
        return _error(400, "invalid_shop_name", f"shop_name must be 1-{SHOP_NAME_MAX} characters")
    address = _clean_text(body.get("address"), ADDRESS_MAX)
    if address is None:
        return _error(400, "invalid_address", f"address must be 1-{ADDRESS_MAX} characters")
    lat = location._coord(body.get("lat"), 90.0)
    lng = location._coord(body.get("lng"), 180.0)
    if lat is None or lng is None:
        return _error(400, "invalid_location", "lat must be -90..90 and lng -180..180 (numbers)")

    collection = os.environ.get("GEOFENCE_COLLECTION", "")
    if not collection:
        return _error(503, "location_unavailable", "Shop registration is not available right now")

    # Geofence first: if it fails nothing is saved and the shop can simply retry.
    try:
        location._get_geo_client().put_geofence(
            CollectionName=collection,
            GeofenceId=caller_id,
            Geometry={"Circle": {"Center": [lng, lat], "Radius": RADIUS_M}},
        )
    except (ClientError, BotoCoreError) as exc:
        code = exc.response.get("Error", {}).get("Code", "") if isinstance(exc, ClientError) else type(exc).__name__
        logger.warning(json.dumps({"event": "shop_geofence_failed", "error": code}))
        return _error(503, "location_unavailable", "Could not save the shop location, try again")

    now = int(time.time())
    table = get_table()
    existing = table.get_item(Key=_profile_key(caller_id), ConsistentRead=True).get("Item") or {}
    item = {
        **_profile_key(caller_id),
        "entity": "KIOSK_PROFILE",
        "kiosk_id": caller_id,
        "shop_name": shop_name,
        "address": address,
        # Round to ~1 cm: enough for a 200 m circle, and floats can't go into DynamoDB.
        "lat": Decimal(str(round(lat, 7))),
        "lng": Decimal(str(round(lng, 7))),
        "radius_m": RADIUS_M,
        "location_source": "SELF_REPORTED",
        "registered_at": int(existing.get("registered_at", now)),
        "updated_at": now,
    }
    table.put_item(Item=item)
    logger.info(json.dumps({"event": "shop_registered", "updated": bool(existing)}))
    return _json(200, _view(item))
