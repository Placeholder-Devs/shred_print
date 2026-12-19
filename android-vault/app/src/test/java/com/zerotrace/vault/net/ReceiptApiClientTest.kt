package com.zerotrace.vault.net

import com.zerotrace.vault.receipt.DebugFakeReceiptData
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.atomic.AtomicLong

class ReceiptApiClientTest {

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
    fun fetches200ReceiptAndPublicKeyWithBearerHeader() {
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody(DebugFakeReceiptData.FAKE_RECEIPT_JSON)
        )
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody(
                    """{"kms_key_id":"arn:aws:kms:ap-south-1:000000000000:key/test","signing_algorithm":"ECDSA_SHA_256","public_key_spki_b64":"SPKI_B64"}"""
                )
        )

        val client = ReceiptApiClient(server.url("/").toString())
        val result = client.fetchReceiptWithRetry("test-session-1", auth)
        assertTrue(result is ReceiptApiClient.ReceiptFetchResult.Success)
        val receipt = (result as ReceiptApiClient.ReceiptFetchResult.Success).receipt
        assertEquals("test-session-1", receipt.sessionId)
        assertEquals("Bearer id-token-123", server.takeRequest().getHeader("Authorization"))

        val pubKey = client.getPublicKey(auth)
        assertEquals("SPKI_B64", pubKey.publicKeySpkiB64)
        assertEquals("ECDSA_SHA_256", pubKey.signingAlgorithm)
    }

    @Test
    fun retries409ThenSucceedsOn200() {
        server.enqueue(
            MockResponse()
                .setResponseCode(409)
                .setBody("""{"error":"receipt_not_ready"}""")
        )
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody(DebugFakeReceiptData.FAKE_RECEIPT_JSON)
        )

        val fakeNow = AtomicLong(0L)
        val client = ReceiptApiClient(server.url("/").toString())
        val result = client.fetchReceiptWithRetry(
            sessionId = "test-session-1",
            auth = auth,
            retryIntervalMs = 2_000L,
            maxWaitMs = 60_000L,
            clockMs = { fakeNow.get() },
            sleepFn = { ms -> fakeNow.addAndGet(ms) }
        )

        assertTrue(result is ReceiptApiClient.ReceiptFetchResult.Success)
        assertEquals(2_000L, fakeNow.get())
    }

    @Test
    fun stopsAfter60SecondsOf409ReceiptNotReady() {
        repeat(35) {
            server.enqueue(
                MockResponse()
                    .setResponseCode(409)
                    .setBody("""{"error":"receipt_not_ready"}""")
            )
        }

        val fakeNow = AtomicLong(0L)
        val client = ReceiptApiClient(server.url("/").toString())
        val result = client.fetchReceiptWithRetry(
            sessionId = "test-session-1",
            auth = auth,
            retryIntervalMs = 2_000L,
            maxWaitMs = 60_000L,
            clockMs = { fakeNow.get() },
            sleepFn = { ms -> fakeNow.addAndGet(ms) }
        )

        assertTrue(result is ReceiptApiClient.ReceiptFetchResult.NotReadyTimeout)
        assertEquals(60_000L, fakeNow.get())
    }

    @Test
    fun returnsClearErrorOn403And404() {
        server.enqueue(MockResponse().setResponseCode(403).setBody("""{"error":"forbidden"}"""))
        server.enqueue(MockResponse().setResponseCode(404).setBody("""{"error":"not_found"}"""))

        val client = ReceiptApiClient(server.url("/").toString())

        val r403 = client.fetchReceiptWithRetry("s1", auth)
        assertTrue(r403 is ReceiptApiClient.ReceiptFetchResult.Error)
        assertEquals(403, (r403 as ReceiptApiClient.ReceiptFetchResult.Error).statusCode)

        val r404 = client.fetchReceiptWithRetry("s2", auth)
        assertTrue(r404 is ReceiptApiClient.ReceiptFetchResult.Error)
        assertEquals(404, (r404 as ReceiptApiClient.ReceiptFetchResult.Error).statusCode)
    }
}
