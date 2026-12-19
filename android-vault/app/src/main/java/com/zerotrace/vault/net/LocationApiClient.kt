package com.zerotrace.vault.net

import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Locale

enum class LocationStatus {
    VERIFIED,
    TOO_FAR,
    UNVERIFIED
}

data class LocationResult(
    val status: LocationStatus,
    val distanceMeters: Int? = null
)

sealed class ShopGeofence {
    data class Found(
        val kioskId: String?,
        val lat: Double,
        val lng: Double,
        val radiusM: Double,
        val locationSource: String? = null
    ) : ShopGeofence()

    object Unverified : ShopGeofence()
}

object LocationDisplay {
    fun formatStatusText(result: LocationResult): String {
        return when (result.status) {
            LocationStatus.VERIFIED -> "At the print shop"
            LocationStatus.TOO_FAR -> "You're not near this kiosk"
            LocationStatus.UNVERIFIED -> "Location Unverified"
        }
    }

    fun isWarning(result: LocationResult): Boolean {
        return result.status == LocationStatus.TOO_FAR
    }
}

interface LocationVerifier {
    fun verifyLocation(
        sessionId: String,
        lat: Double,
        lng: Double,
        auth: VaultApiClient.AuthConfig
    ): LocationResult
}

/**
 * Privacy-preserving location client that fetches only the print shop's public geofence
 * metadata (`GET /v1/sessions/{session_id}/geofence` or `GET /v1/kiosks/{kiosk_id}/geofence`)
 * and computes the Haversine distance strictly on-device via [GeoDistance].
 *
 * User GPS coordinates are NEVER transmitted over the network or logged.
 * Any HTTP, timeout, unregistered, or parse error maps to [ShopGeofence.Unverified] /
 * [LocationStatus.UNVERIFIED].
 */
class HttpLocationVerifier(
    baseUrl: String,
    private val connectTimeoutMs: Int = 4_000,
    private val readTimeoutMs: Int = 4_000
) : LocationVerifier {

    private val normalizedBaseUrl: String = baseUrl.trimEnd('/')

    fun fetchSessionGeofence(sessionId: String, idToken: String): ShopGeofence {
        return fetchSessionGeofence(
            sessionId = sessionId,
            auth = VaultApiClient.AuthConfig(useDevAuthHeader = false, jwtToken = idToken)
        )
    }

    fun fetchSessionGeofence(
        sessionId: String,
        auth: VaultApiClient.AuthConfig
    ): ShopGeofence {
        if (sessionId.isBlank()) return ShopGeofence.Unverified
        val encoded = encodePathSegment(sessionId)
        return fetchGeofence("/v1/sessions/$encoded/geofence", auth)
    }

    fun fetchKioskGeofence(kioskId: String, idToken: String): ShopGeofence {
        return fetchKioskGeofence(
            kioskId = kioskId,
            auth = VaultApiClient.AuthConfig(useDevAuthHeader = false, jwtToken = idToken)
        )
    }

    fun fetchKioskGeofence(
        kioskId: String,
        auth: VaultApiClient.AuthConfig
    ): ShopGeofence {
        if (kioskId.isBlank()) return ShopGeofence.Unverified
        val encoded = encodePathSegment(kioskId)
        return fetchGeofence("/v1/kiosks/$encoded/geofence", auth)
    }

    fun checkProximityLocally(
        userLat: Double,
        userLng: Double,
        sessionId: String,
        idToken: String
    ): LocationResult {
        return checkProximityLocally(
            userLat = userLat,
            userLng = userLng,
            sessionId = sessionId,
            auth = VaultApiClient.AuthConfig(useDevAuthHeader = false, jwtToken = idToken)
        )
    }

    fun checkProximityLocally(
        userLat: Double,
        userLng: Double,
        sessionId: String,
        auth: VaultApiClient.AuthConfig
    ): LocationResult {
        if (!userLat.isFinite() || userLat !in -90.0..90.0 ||
            !userLng.isFinite() || userLng !in -180.0..180.0
        ) {
            return LocationResult(LocationStatus.UNVERIFIED, null)
        }
        return when (val geofence = fetchSessionGeofence(sessionId, auth)) {
            is ShopGeofence.Found -> {
                val eval = GeoDistance.evaluateGeofence(
                    userLat = userLat,
                    userLng = userLng,
                    shopLat = geofence.lat,
                    shopLng = geofence.lng,
                    radiusMeters = geofence.radiusM
                )
                LocationResult(status = eval.status, distanceMeters = eval.distanceMeters)
            }
            ShopGeofence.Unverified -> LocationResult(LocationStatus.UNVERIFIED, null)
        }
    }

    /**
     * Fetches the session's public shop geofence over GET and compares [lat]/[lng] locally.
     * Never sends [lat] or [lng] over the network.
     */
    override fun verifyLocation(
        sessionId: String,
        lat: Double,
        lng: Double,
        auth: VaultApiClient.AuthConfig
    ): LocationResult {
        return checkProximityLocally(
            userLat = lat,
            userLng = lng,
            sessionId = sessionId,
            auth = auth
        )
    }

    private fun fetchGeofence(
        path: String,
        auth: VaultApiClient.AuthConfig
    ): ShopGeofence {
        val endpoint = "$normalizedBaseUrl$path"
        val (authHeaderName, authHeaderValue) = auth.headerPair()
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                setRequestProperty("Accept", "application/json")
                setRequestProperty(authHeaderName, authHeaderValue)
            }
            val code = conn.responseCode
            if (code !in 200..299) {
                return ShopGeofence.Unverified
            }
            val body = conn.inputStream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() }
                ?: return ShopGeofence.Unverified
            parseGeofenceResponse(body)
        } catch (_: Exception) {
            ShopGeofence.Unverified
        } finally {
            conn?.disconnect()
        }
    }

    internal fun parseGeofenceResponse(body: String): ShopGeofence {
        val obj = try {
            JsonParser.parseString(body).takeIf { it.isJsonObject }?.asJsonObject
                ?: return ShopGeofence.Unverified
        } catch (_: Exception) {
            return ShopGeofence.Unverified
        }

        val status = obj.getStringOrNull("status")?.trim()?.uppercase(Locale.US)
        if (status == "UNVERIFIED") {
            return ShopGeofence.Unverified
        }

        val geoObj: JsonObject = obj.get("geofence")?.let { elem ->
            if (elem.isJsonNull) return ShopGeofence.Unverified
            if (elem.isJsonObject) elem.asJsonObject else return ShopGeofence.Unverified
        } ?: obj

        val lat = geoObj.getDoubleOrNull("lat") ?: return ShopGeofence.Unverified
        val lng = geoObj.getDoubleOrNull("lng") ?: return ShopGeofence.Unverified
        val radiusM = geoObj.getDoubleOrNull("radius_m") ?: return ShopGeofence.Unverified

        if (!lat.isFinite() || lat !in -90.0..90.0 ||
            !lng.isFinite() || lng !in -180.0..180.0 ||
            !radiusM.isFinite() || radiusM < 0.0
        ) {
            return ShopGeofence.Unverified
        }

        val kioskId = obj.getStringOrNull("kiosk_id") ?: geoObj.getStringOrNull("kiosk_id")
        val locationSource =
            obj.getStringOrNull("location_source") ?: geoObj.getStringOrNull("location_source")

        return ShopGeofence.Found(
            kioskId = kioskId,
            lat = lat,
            lng = lng,
            radiusM = radiusM,
            locationSource = locationSource
        )
    }

    private fun JsonObject.getStringOrNull(key: String): String? {
        val elem: JsonElement = get(key) ?: return null
        return if (elem.isJsonPrimitive && elem.asJsonPrimitive.isString) elem.asString else null
    }

    private fun JsonObject.getDoubleOrNull(key: String): Double? {
        val elem: JsonElement = get(key) ?: return null
        if (!elem.isJsonPrimitive || !elem.asJsonPrimitive.isNumber) return null
        return try {
            elem.asDouble
        } catch (_: Exception) {
            null
        }
    }

    private fun encodePathSegment(segment: String): String {
        return URLEncoder.encode(segment, StandardCharsets.UTF_8.name()).replace("+", "%20")
    }
}

/**
 * Fake [LocationVerifier] for unit tests and debug-only offline testing.
 */
class FakeLocationVerifier(
    private val result: LocationResult = LocationResult(LocationStatus.VERIFIED, 140)
) : LocationVerifier {
    override fun verifyLocation(
        sessionId: String,
        lat: Double,
        lng: Double,
        auth: VaultApiClient.AuthConfig
    ): LocationResult = result
}
