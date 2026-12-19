package com.zerotrace.vault.net

import com.google.gson.JsonParser
import okhttp3.OkHttpClient
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class OwnerWebSocketClientTest {

    /**
     * Mock-server side of a WebSocket that answers the client's close frame, like a real
     * server does. Without it the closing handshake never finishes, and MockWebServer.shutdown()
     * waits ~5 s and then throws "Gave up waiting for queue to shut down" (flaky on slow CI).
     */
    private open class ServerSocket : WebSocketListener() {
        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            webSocket.close(1000, null)
        }
    }

    private lateinit var server: MockWebServer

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
    fun connectsWithOwnerQueryParamsParsesEventsAndSendsKeyRelay() {
        val connectedLatch = CountDownLatch(1)
        val pairedLatch = CountDownLatch(1)
        val pubkeyLatch = CountDownLatch(1)
        val wipeLatch = CountDownLatch(1)
        val relayReceivedLatch = CountDownLatch(1)

        val pairedRef = AtomicReference<OwnerWebSocketClient.SessionPairedEvent>()
        val pubkeyRef = AtomicReference<OwnerWebSocketClient.KioskPubkeyEvent>()
        val wipeRef = AtomicReference<OwnerWebSocketClient.WipeAttestedEvent>()
        val relayPayloadRef = AtomicReference<String>()

        server.enqueue(
            MockResponse().withWebSocketUpgrade(object : ServerSocket() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    webSocket.send("""{"event":"session.paired","session_id":"sess-1","kiosk_id":"kiosk-sub-1"}""")
                    webSocket.send("""{"event":"kiosk.pubkey","pk_kiosk_b64":"AAAA","printer_class":"Direct RAM-Only IPP","printer_name":"HP M404"}""")
                    webSocket.send("""{"event":"wipe.attested","wiped_bytes":2048,"verified_zero":true,"key_pinned":true,"buffer_pinned":false,"sha256_hex":"deadbeef"}""")
                }

                override fun onMessage(webSocket: WebSocket, text: String) {
                    relayPayloadRef.set(text)
                    relayReceivedLatch.countDown()
                }
            })
        )

        val wsUrl = server.url("/prod").toString().replaceFirst("http://", "ws://")
        val client = OwnerWebSocketClient(
            wsBaseUrl = wsUrl,
            sessionId = "sess-1",
            accessToken = "acc-tok-123",
            listener = object : OwnerWebSocketClient.Listener {
                override fun onConnected() = connectedLatch.countDown()
                override fun onSessionPaired(event: OwnerWebSocketClient.SessionPairedEvent) {
                    pairedRef.set(event)
                    pairedLatch.countDown()
                }
                override fun onKioskPubkey(event: OwnerWebSocketClient.KioskPubkeyEvent) {
                    pubkeyRef.set(event)
                    pubkeyLatch.countDown()
                }
                override fun onWipeAttested(event: OwnerWebSocketClient.WipeAttestedEvent) {
                    wipeRef.set(event)
                    wipeLatch.countDown()
                }
            }
        )

        try {
            client.connect()
            assertTrue(connectedLatch.await(5, TimeUnit.SECONDS))
            assertTrue(pairedLatch.await(5, TimeUnit.SECONDS))
            assertTrue(pubkeyLatch.await(5, TimeUnit.SECONDS))
            assertTrue(wipeLatch.await(5, TimeUnit.SECONDS))

            // The server-side listener's response.request has no query string, so read
            // the upgrade request MockWebServer recorded (the URL the client really sent).
            val url = server.takeRequest(5, TimeUnit.SECONDS)!!.requestUrl!!
            assertEquals("sess-1", url.queryParameter("session_id"))
            assertEquals("owner", url.queryParameter("role"))
            assertEquals("acc-tok-123", url.queryParameter("token"))
            assertNull(url.queryParameter("user_id"))

            assertEquals("sess-1", pairedRef.get().sessionId)
            assertEquals("kiosk-sub-1", pairedRef.get().kioskId)

            assertEquals("AAAA", pubkeyRef.get().pkKioskB64)
            assertEquals("Direct RAM-Only IPP", pubkeyRef.get().printerClass)
            assertEquals("HP M404", pubkeyRef.get().printerName)

            assertEquals(2048L, wipeRef.get().wipedBytes)
            assertTrue(wipeRef.get().verifiedZero)
            assertTrue(wipeRef.get().keyPinned)
            assertFalse(wipeRef.get().bufferPinned)
            val wipeStatus = wipeRef.get().toStatusText()
            assertTrue(wipeStatus.contains("verified_zero=true"))
            assertTrue(wipeStatus.contains("wiped_bytes=2048"))
            assertFalse(wipeStatus.contains("deadbeef"))

            assertTrue(client.sendKeyRelay("dGVzdC13cmFwcGVk"))
            assertTrue(relayReceivedLatch.await(5, TimeUnit.SECONDS))
            val relayJson = JsonParser.parseString(relayPayloadRef.get()).asJsonObject
            assertEquals("key-relay", relayJson.get("action").asString)
            assertEquals("dGVzdC13cmFwcGVk", relayJson.get("wrapped_key_b64").asString)
        } finally {
            client.close()
        }
    }

    @Test
    fun stopsReconnectingOn401Rejection() {
        val rejectedLatch = CountDownLatch(1)
        val rejectedCode = AtomicInteger(0)
        val reconnectCount = AtomicInteger(0)

        server.enqueue(MockResponse().setResponseCode(401))

        val wsUrl = server.url("/prod").toString().replaceFirst("http://", "ws://")
        val client = OwnerWebSocketClient(
            wsBaseUrl = wsUrl,
            sessionId = "sess-401",
            accessToken = "expired-token",
            initialBackoffMs = 50L,
            maxBackoffMs = 100L,
            listener = object : OwnerWebSocketClient.Listener {
                override fun onRejected(statusCode: Int, message: String) {
                    rejectedCode.set(statusCode)
                    rejectedLatch.countDown()
                }
                override fun onReconnecting(attempt: Int, delayMs: Long) {
                    reconnectCount.incrementAndGet()
                }
            }
        )

        try {
            client.connect()
            assertTrue(rejectedLatch.await(5, TimeUnit.SECONDS))
            assertEquals(401, rejectedCode.get())
            Thread.sleep(150)
            assertEquals(0, reconnectCount.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun reconnectsWithCappedBackoffOnUnexpectedDrop() {
        val connectedTwiceLatch = CountDownLatch(2)
        val reconnectingLatch = CountDownLatch(1)
        val connectCount = AtomicInteger(0)

        server.enqueue(
            MockResponse().withWebSocketUpgrade(object : ServerSocket() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    webSocket.close(1011, "simulated_drop")
                }
            })
        )
        server.enqueue(
            MockResponse().withWebSocketUpgrade(ServerSocket())
        )

        val wsUrl = server.url("/prod").toString().replaceFirst("http://", "ws://")
        val client = OwnerWebSocketClient(
            wsBaseUrl = wsUrl,
            sessionId = "sess-drop",
            accessToken = "acc-tok",
            client = OkHttpClient(),
            initialBackoffMs = 50L,
            maxBackoffMs = 100L,
            listener = object : OwnerWebSocketClient.Listener {
                override fun onConnected() {
                    connectCount.incrementAndGet()
                    connectedTwiceLatch.countDown()
                }
                override fun onReconnecting(attempt: Int, delayMs: Long) {
                    reconnectingLatch.countDown()
                }
            }
        )

        try {
            client.connect()
            assertTrue(reconnectingLatch.await(5, TimeUnit.SECONDS))
            assertTrue(connectedTwiceLatch.await(5, TimeUnit.SECONDS))
            assertEquals(2, connectCount.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun parsesAllowlistedPrinterTlsModesAndIgnoresUnknownOrOmittedValues() {
        val modes = listOf(
            """{"event":"kiosk.pubkey","pk_kiosk_b64":"AAAA","printer_class":"C1","printer_name":"P1","printer_tls_mode":"ipps_pinned"}""",
            """{"event":"kiosk.pubkey","pk_kiosk_b64":"AAAA","printer_class":"C1","printer_name":"P1","printer_tls_mode":"ipps_unpinned"}""",
            """{"event":"kiosk.pubkey","pk_kiosk_b64":"AAAA","printer_class":"C1","printer_name":"P1","printer_tls_mode":"ipp_plaintext"}""",
            """{"event":"kiosk.pubkey","pk_kiosk_b64":"AAAA","printer_class":"C1","printer_name":"P1"}""",
            """{"event":"kiosk.pubkey","pk_kiosk_b64":"AAAA","printer_class":"C1","printer_name":"P1","printer_tls_mode":"ssl_v3"}""",
            """{"event":"kiosk.pubkey","pk_kiosk_b64":"AAAA","printer_class":"C1","printer_name":"P1","printer_tls_mode":null}""",
            """{"event":"kiosk.pubkey","pk_kiosk_b64":"AAAA","printer_class":"C1","printer_name":"P1","printer_tls_mode":123}"""
        )
        val received = mutableListOf<OwnerWebSocketClient.KioskPubkeyEvent>()
        val allReceivedLatch = CountDownLatch(modes.size)

        server.enqueue(
            MockResponse().withWebSocketUpgrade(object : ServerSocket() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    modes.forEach { webSocket.send(it) }
                }
            })
        )

        val wsUrl = server.url("/prod").toString().replaceFirst("http://", "ws://")
        val client = OwnerWebSocketClient(
            wsBaseUrl = wsUrl,
            sessionId = "sess-tls",
            accessToken = "acc-tok",
            listener = object : OwnerWebSocketClient.Listener {
                override fun onKioskPubkey(event: OwnerWebSocketClient.KioskPubkeyEvent) {
                    synchronized(received) { received.add(event) }
                    allReceivedLatch.countDown()
                }
            }
        )

        try {
            client.connect()
            assertTrue(allReceivedLatch.await(5, TimeUnit.SECONDS))
            assertEquals("ipps_pinned", received[0].printerTlsMode)
            assertEquals("ipps_unpinned", received[1].printerTlsMode)
            assertEquals("ipp_plaintext", received[2].printerTlsMode)
            assertNull(received[3].printerTlsMode)
            assertNull(received[4].printerTlsMode)
            assertNull(received[5].printerTlsMode)
            assertNull(received[6].printerTlsMode)
        } finally {
            client.close()
        }
    }
}
