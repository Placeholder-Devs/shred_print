package com.zerotrace.vault.net

import com.google.gson.Gson
import java.net.HttpURLConnection
import java.net.URL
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
 * Real HTTP client for `POST /v1/sessions/{session_id}/location`.
 * Uses short timeouts and maps any HTTP, timeout, or parse error to [LocationStatus.UNVERIFIED].
 * Never logs coordinates.
 */
class HttpLocationVerifier(
    baseUrl: String,
    private val gson: Gson = Gson(),
    private val connectTimeoutMs: Int = 4_000,
    private val readTimeoutMs: Int = 4_000
) : LocationVerifier {

    private val normalizedBaseUrl: String = baseUrl.trimEnd('/')

    private data class LocationRequestDto(
        val lat: Double,
        val lng: Double
    )

    private data class LocationResponseDto(
        val status: String?,
        val distance_m: Int?
    )

    override fun verifyLocation(
        sessionId: String,
        lat: Double,
        lng: Double,
        auth: VaultApiClient.AuthConfig
    ): LocationResult {
        val endpoint = "$normalizedBaseUrl/v1/sessions/$sessionId/location"
        val jsonBytes = gson.toJson(LocationRequestDto(lat = lat, lng = lng))
            .toByteArray(StandardCharsets.UTF_8)
        val (authHeaderName, authHeaderValue) = auth.headerPair()

        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                setRequestProperty("Content-Type", "application/json")
                setRequestProperty("Accept", "application/json")
                setRequestProperty(authHeaderName, authHeaderValue)
                setFixedLengthStreamingMode(jsonBytes.size)
            }
            conn.outputStream.use { out ->
                out.write(jsonBytes)
                out.flush()
            }
            val code = conn.responseCode
            if (code !in 200..299) {
                return LocationResult(LocationStatus.UNVERIFIED, null)
            }
            val body = conn.inputStream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() }
                ?: return LocationResult(LocationStatus.UNVERIFIED, null)
            val dto = gson.fromJson(body, LocationResponseDto::class.java)
            val status = when (dto?.status?.trim()?.uppercase(Locale.US)) {
                "VERIFIED" -> LocationStatus.VERIFIED
                "TOO_FAR" -> LocationStatus.TOO_FAR
                else -> LocationStatus.UNVERIFIED
            }
            LocationResult(status = status, distanceMeters = dto?.distance_m)
        } catch (_: Exception) {
            LocationResult(LocationStatus.UNVERIFIED, null)
        } finally {
            conn?.disconnect()
        }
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
