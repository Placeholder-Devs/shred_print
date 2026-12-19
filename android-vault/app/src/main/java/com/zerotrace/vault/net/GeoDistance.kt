package com.zerotrace.vault.net

import kotlin.math.asin
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Pure-JVM great-circle distance and local geofence evaluation helpers.
 * Keeps user GPS coordinates strictly on-device.
 */
object GeoDistance {

    const val EARTH_RADIUS_METERS: Double = 6_371_000.0

    data class GeofenceResult(
        val status: LocationStatus,
        val distanceMeters: Int
    )

    fun haversineMeters(
        lat1: Double,
        lng1: Double,
        lat2: Double,
        lng2: Double
    ): Double {
        validateCoord(lat1, 90.0, "lat1")
        validateCoord(lng1, 180.0, "lng1")
        validateCoord(lat2, 90.0, "lat2")
        validateCoord(lng2, 180.0, "lng2")

        val p1 = Math.toRadians(lat1)
        val p2 = Math.toRadians(lat2)
        val dp = p2 - p1
        val dl = Math.toRadians(lng2 - lng1)

        val sinDp = sin(dp / 2.0)
        val sinDl = sin(dl / 2.0)
        val a = sinDp * sinDp + cos(p1) * cos(p2) * sinDl * sinDl
        return 2.0 * EARTH_RADIUS_METERS * asin(min(1.0, sqrt(a)))
    }

    fun evaluateGeofence(
        userLat: Double,
        userLng: Double,
        shopLat: Double,
        shopLng: Double,
        radiusMeters: Double
    ): GeofenceResult {
        require(radiusMeters.isFinite() && radiusMeters >= 0.0) {
            "radiusMeters must be finite and non-negative"
        }
        val meters = haversineMeters(userLat, userLng, shopLat, shopLng)
        val status = if (meters <= radiusMeters) {
            LocationStatus.VERIFIED
        } else {
            LocationStatus.TOO_FAR
        }
        return GeofenceResult(status = status, distanceMeters = meters.roundToInt())
    }

    private fun validateCoord(value: Double, limit: Double, name: String) {
        require(value.isFinite() && value in -limit..limit) {
            "$name must be a finite number within [-$limit, $limit]"
        }
    }
}
