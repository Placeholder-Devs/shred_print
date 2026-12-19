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
    fun mapsVerifiedTooFarUnverifiedAndMissingDistance() {
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"status":"VERIFIED","distance_m":140}"""))
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"status":"TOO_FAR","distance_m":950}"""))
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"status":"UNVERIFIED"}"""))

        val client = HttpLocationVerifier(server.url("/").toString())

        val verified = client.verifyLocation("sess-1", 12.97, 77.59, auth)
        assertEquals(LocationStatus.VERIFIED, verified.status)
        assertEquals(140, verified.distanceMeters)
        assertEquals("At the print shop", LocationDisplay.formatStatusText(verified))
        assertFalse(LocationDisplay.isWarning(verified))
        val req1 = server.takeRequest()
        assertEquals("/v1/sessions/sess-1/location", req1.path)
        assertEquals("Bearer id-token-123", req1.getHeader("Authorization"))

        val tooFar = client.verifyLocation("sess-1", 12.97, 77.59, auth)
        assertEquals(LocationStatus.TOO_FAR, tooFar.status)
        assertEquals("You're not near this kiosk", LocationDisplay.formatStatusText(tooFar))
        assertTrue(LocationDisplay.isWarning(tooFar))

        val unverified = client.verifyLocation("sess-1", 12.97, 77.59, auth)
        assertEquals(LocationStatus.UNVERIFIED, unverified.status)
        assertNull(unverified.distanceMeters)
        assertEquals("Location Unverified", LocationDisplay.formatStatusText(unverified))
    }

    @Test
    fun httpErrorAndPermissionDeniedPathMapToLocationUnverified() {
        server.enqueue(MockResponse().setResponseCode(500).setBody("server error"))
        val client = HttpLocationVerifier(server.url("/").toString())

        val errResult = client.verifyLocation("sess-1", 12.97, 77.59, auth)
        assertEquals(LocationStatus.UNVERIFIED, errResult.status)
        assertEquals("Location Unverified", LocationDisplay.formatStatusText(errResult))

        val deniedOrNoFix = FakeLocationVerifier(LocationResult(LocationStatus.UNVERIFIED, null))
            .verifyLocation("sess-1", 0.0, 0.0, auth)
        assertEquals("Location Unverified", LocationDisplay.formatStatusText(deniedOrNoFix))
    }
}
