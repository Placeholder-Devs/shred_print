package com.zerotrace.vault.net

import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class LocationApiClientTest {

    private lateinit var server: MockWebServer
    private val auth = VaultApiClient.AuthConfig(useDevAuthHeader = false, jwtToken = "id-token-123")

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    @Test
    fun fetchesSessionGeofenceViaGetWithoutSendingUserCoordinatesAndComputesDistanceLocally() {
        val shopJson = """{"kiosk_id":"kiosk-1","lat":12.9756,"lng":77.6066,"radius_m":200,"location_source":"self_reported"}"""
        server.enqueue(MockResponse().setResponseCode(200).setBody(shopJson))
        server.enqueue(MockResponse().setResponseCode(200).setBody(shopJson))

        val client = HttpLocationVerifier(server.url("/").toString())

        // User near MG Road shop (~140m away)
        val userNearLat = 12.9765123
        val userNearLng = 77.6075456
        val verified = client.checkProximityLocally(userNearLat, userNearLng, "sess-1", "id-token-123")
        assertEquals(LocationStatus.VERIFIED, verified.status)
        assertTrue((verified.distanceMeters ?: -1) in 120..160)
        assertEquals("At the print shop", LocationDisplay.formatStatusText(verified))
        assertFalse(LocationDisplay.isWarning(verified))

        val req1 = server.takeRequest()
        assertEquals("GET", req1.method)
        assertEquals("/v1/sessions/sess-1/geofence", req1.path)
        assertEquals("Bearer id-token-123", req1.getHeader("Authorization"))
        assertEquals(0L, req1.bodySize)
        val req1Dump = "${req1.path} ${req1.headers} ${req1.body.readUtf8()}"
        assertFalse(req1Dump.contains("12.9765"))
        assertFalse(req1Dump.contains("77.6075"))
        assertFalse(req1Dump.contains("lat="))
        assertFalse(req1Dump.contains("lng="))

        // User ~5km away (Koramangala) via compatible verifyLocation() method
        val userFarLat = 12.9352999
        val userFarLng = 77.6245888
        val tooFar = client.verifyLocation("sess-1", userFarLat, userFarLng, auth)
        assertEquals(LocationStatus.TOO_FAR, tooFar.status)
        assertTrue((tooFar.distanceMeters ?: -1) in 4_500..5_500)
        assertEquals("You're not near this kiosk", LocationDisplay.formatStatusText(tooFar))
        assertTrue(LocationDisplay.isWarning(tooFar))

        val req2 = server.takeRequest()
        assertEquals("GET", req2.method)
        assertEquals("/v1/sessions/sess-1/geofence", req2.path)
        assertEquals(0L, req2.bodySize)
        val req2Dump = "${req2.path} ${req2.headers} ${req2.body.readUtf8()}"
        assertFalse(req2Dump.contains("12.9352"))
        assertFalse(req2Dump.contains("77.6245"))
    }

    @Test
    fun fetchKioskGeofenceSupportsNestedAndTopLevelPayloads() {
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{"kiosk_id":"kiosk-99","geofence":{"lat":12.97,"lng":77.59,"radius_m":250},"location_source":"admin"}"""
            )
        )
        val client = HttpLocationVerifier(server.url("/").toString())
        val found = client.fetchKioskGeofence("kiosk-99", "tok-abc")
        assertTrue(found is ShopGeofence.Found)
        found as ShopGeofence.Found
        assertEquals("kiosk-99", found.kioskId)
        assertEquals(12.97, found.lat, 1e-6)
        assertEquals(77.59, found.lng, 1e-6)
        assertEquals(250.0, found.radiusM, 1e-6)
        assertEquals("admin", found.locationSource)

        val req = server.takeRequest()
        assertEquals("GET", req.method)
        assertEquals("/v1/kiosks/kiosk-99/geofence", req.path)
        assertEquals("Bearer tok-abc", req.getHeader("Authorization"))
    }

    @Test
    fun unregistered404ServerErrorMalformedJsonAndInvalidCoordsMapToUnverified() {
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"status":"UNVERIFIED"}"""))
        server.enqueue(MockResponse().setResponseCode(404).setBody("""{"error":"not_found"}"""))
        server.enqueue(MockResponse().setResponseCode(500).setBody("server error"))
        server.enqueue(MockResponse().setResponseCode(200).setBody("{bad json"))
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"lat":999,"lng":77.59,"radius_m":200}"""))

        val client = HttpLocationVerifier(server.url("/").toString())

        repeat(5) {
            val result = client.verifyLocation("sess-1", 12.97, 77.59, auth)
            assertEquals(LocationStatus.UNVERIFIED, result.status)
            assertNull(result.distanceMeters)
            assertEquals("Location Unverified", LocationDisplay.formatStatusText(result))
        }

        // Invalid local user coordinates return UNVERIFIED without making an HTTP call
        val badLocal = client.verifyLocation("sess-1", Double.NaN, 77.59, auth)
        assertEquals(LocationStatus.UNVERIFIED, badLocal.status)
        assertEquals(5, server.requestCount)

        val deniedOrNoFix = FakeLocationVerifier(LocationResult(LocationStatus.UNVERIFIED, null))
            .verifyLocation("sess-1", 0.0, 0.0, auth)
        assertEquals("Location Unverified", LocationDisplay.formatStatusText(deniedOrNoFix))
    }
}
