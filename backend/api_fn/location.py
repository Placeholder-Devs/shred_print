"""Location geofence lookup & legacy server-side check (docs/TECHNICAL_REFERENCE.md §3, §4c).

Preferred privacy-preserving endpoints (on-device geofencing, zero user GPS sent to AWS):
  GET /v1/kiosks/{kiosk_id}/geofence
  GET /v1/sessions/{session_id}/geofence
    -> {"status": "FOUND", "kiosk_id": "...", "lat": .., "lng": .., "radius_m": .., "location_source": "SELF_REPORTED"}
    -> {"status": "UNVERIFIED"}

Legacy deprecated endpoint (kept for backward compatibility):
  POST /v1/sessions/{session_id}/location  {"lat": .., "lng": ..}
    -> {"status": "VERIFIED" | "TOO_FAR" | "UNVERIFIED", "distance_m": 140}

Each kiosk is registered once as a circular geofence (default radius 200 m) in
the stack's Amazon Location Service geofence collection, with the geofence ID =
the kiosk's Cognito sub (scripts/register_kiosk_location.py).

It is information for the owner, never a gate: anything missing or failing
(no paired kiosk, kiosk not registered, Location Service error) returns
UNVERIFIED with 200, and Approve/Deny keep working.

Privacy: coordinates (phone or shop) are never logged or stored on sessions.
"""

import json
import logging
import math
import os
import time
from typing import Any, Callable, Dict, Mapping, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

VERIFIED = "VERIFIED"
TOO_FAR = "TOO_FAR"
UNVERIFIED = "UNVERIFIED"
_EARTH_RADIUS_M = 6_371_008.8
# Short: the phone shows "checking..." while it waits; a slow answer is UNVERIFIED.
_GEO_CONFIG = Config(connect_timeout=2, read_timeout=3, retries={"max_attempts": 2, "mode": "standard"})
_GONE_STATUSES = ("DENIED", "WIPED", "EXPIRED", "CONSUMED")

_GEO_CLIENT = None


def _get_geo_client():
    global _GEO_CLIENT
    if _GEO_CLIENT is None:
        _GEO_CLIENT = boto3.client("location", config=_GEO_CONFIG)
    return _GEO_CLIENT


def _json(status_code: int, payload: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(payload),
    }


def _error(status_code: int, code: str, message: str) -> Dict[str, Any]:
    return _json(status_code, {"error": code, "message": message})


def distance_m(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    """Great-circle (haversine) distance in metres."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lng2 - lng1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * _EARTH_RADIUS_M * math.asin(min(1.0, math.sqrt(a)))


def _coord(value: Any, limit: float) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    if not math.isfinite(value) or abs(value) > limit:
        return None
    return value


def _kiosk_circle(kiosk_id: str):
    """(lat, lng, radius_m) of the kiosk's registered geofence, or None."""
    collection = os.environ.get("GEOFENCE_COLLECTION", "").strip()
    if not collection:
        return None
    try:
        geofence = _get_geo_client().get_geofence(CollectionName=collection, GeofenceId=kiosk_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            logger.error("Location Service get_geofence failed (%s)", exc.response.get("Error", {}).get("Code"))
        return None
    except BotoCoreError as exc:
        logger.error("Location Service unreachable (%s)", type(exc).__name__)
        return None
    circle = (geofence.get("Geometry") or {}).get("Circle")
    if not circle or len(circle.get("Center") or []) != 2:
        return None
    lng, lat = circle["Center"]  # Location Service order is [longitude, latitude]
    return float(lat), float(lng), float(circle["Radius"])


def _geofence_response(kiosk_id: Optional[str], is_safe_segment: Callable[[Any], bool]) -> Dict[str, Any]:
    """Return public shop geofence coordinates for on-device distance check, or UNVERIFIED."""
    circle = _kiosk_circle(kiosk_id) if kiosk_id and is_safe_segment(kiosk_id) else None
    if circle is None:
        return _json(200, {"status": UNVERIFIED})
    k_lat, k_lng, radius = circle
    return _json(
        200,
        {
            "status": "FOUND",
            "kiosk_id": kiosk_id,
            "lat": k_lat,
            "lng": k_lng,
            "radius_m": radius,
            "location_source": "SELF_REPORTED",
        },
    )


def handle_get_kiosk_geofence(
    kiosk_id: str,
    is_safe_segment: Callable[[Any], bool],
) -> Dict[str, Any]:
    """GET /v1/kiosks/{kiosk_id}/geofence: return shop's public circle without user GPS."""
    if not is_safe_segment(kiosk_id):
        return _error(400, "invalid_kiosk_id", "Invalid kiosk_id")
    return _geofence_response(kiosk_id, is_safe_segment)


def handle_get_session_geofence(
    session_id: str,
    caller_id: str,
    get_session_meta: Callable[[str], Optional[Mapping[str, Any]]],
    is_safe_segment: Callable[[Any], bool],
) -> Dict[str, Any]:
    """GET /v1/sessions/{session_id}/geofence: return paired kiosk's circle to session owner."""
    if not is_safe_segment(session_id):
        return _error(400, "invalid_session_id", "Invalid session_id")

    item = get_session_meta(session_id)
    if not item:
        return _error(404, "not_found", "Session not found")
    if item.get("owner_id") != caller_id:
        return _error(403, "forbidden", "Only the session owner may fetch the kiosk geofence")
    if int(time.time()) >= int(item["expires_at"]) or item.get("status") in _GONE_STATUSES:
        return _error(410, "session_gone", "Session is expired, denied, or already consumed")

    return _geofence_response(item.get("paired_kiosk_id"), is_safe_segment)


def handle_location_check(
    session_id: str,
    body: Mapping[str, Any],
    caller_id: str,
    get_session_meta: Callable[[str], Optional[Mapping[str, Any]]],
    is_safe_segment: Callable[[Any], bool],
) -> Dict[str, Any]:
    """DEPRECATED: legacy server-side GPS comparison; prefer GET .../geofence + on-device haversine.

    Kept for backward compatibility. Phone coordinates are never logged or stored.
    """
    if not is_safe_segment(session_id):
        return _error(400, "invalid_session_id", "Invalid session_id")
    lat = _coord(body.get("lat"), 90.0)
    lng = _coord(body.get("lng"), 180.0)
    if lat is None or lng is None:
        return _error(400, "invalid_location", "lat (-90..90) and lng (-180..180) numbers are required")

    item = get_session_meta(session_id)
    if not item:
        return _error(404, "not_found", "Session not found")
    if item.get("owner_id") != caller_id:
        return _error(403, "forbidden", "Only the session owner may check its location")
    if int(time.time()) >= int(item["expires_at"]) or item.get("status") in _GONE_STATUSES:
        return _error(410, "session_gone", "Session is expired, denied, or already consumed")

    kiosk_id = item.get("paired_kiosk_id")
    circle = _kiosk_circle(kiosk_id) if kiosk_id and is_safe_segment(kiosk_id) else None
    if circle is None:
        return _json(200, {"status": UNVERIFIED})

    k_lat, k_lng, radius = circle
    meters = distance_m(lat, lng, k_lat, k_lng)
    return _json(200, {"status": VERIFIED if meters <= radius else TOO_FAR, "distance_m": int(round(meters))})
