package com.zerotrace.vault.net

import com.google.gson.Gson
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Owner WebSocket client for Shred Print (`role=owner`).
 *
 * Connects with `session_id`, `role=owner`, and Cognito ACCESS token, parses
 * `session.paired`, `kiosk.pubkey`, and `wipe.attested` events, and reconnects
 * with capped backoff unless closed or rejected with 401/403/410.
 */
class OwnerWebSocketClient(
    private val wsBaseUrl: String,
    private val sessionId: String,
    private val accessToken: String,
    private val listener: Listener,
    private val client: OkHttpClient = defaultClient(),
    private val gson: Gson = Gson(),
    private val initialBackoffMs: Long = 1_000L,
    private val maxBackoffMs: Long = 10_000L
) {
    data class SessionPairedEvent(
        val sessionId: String,
        val kioskId: String
    )

    data class KioskPubkeyEvent(
        val pkKioskB64: String,
        val printerClass: String,
        val printerName: String,
        val printerTlsMode: String? = null
    )

    data class WipeAttestedEvent(
        val wipedBytes: Long,
        val verifiedZero: Boolean,
        val keyPinned: Boolean,
        val bufferPinned: Boolean
    ) {
        fun toStatusText(): String {
            return "Kiosk wipe attested: verified_zero=$verifiedZero, wiped_bytes=$wipedBytes " +
                "(key_pinned=$keyPinned, buffer_pinned=$bufferPinned)."
        }
    }

    interface Listener {
        fun onConnected() {}
        fun onSessionPaired(event: SessionPairedEvent) {}
        fun onKioskPubkey(event: KioskPubkeyEvent) {}
        fun onWipeAttested(event: WipeAttestedEvent) {}
        fun onRejected(statusCode: Int, message: String) {}
        fun onReconnecting(attempt: Int, delayMs: Long) {}
        fun onError(message: String) {}
    }

    private val closedByCaller = AtomicBoolean(false)
    private val reconnectAttempt = AtomicInteger(0)
    private val scheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "OwnerWsReconnect").apply { isDaemon = true }
    }

    @Volatile
    private var activeSocket: WebSocket? = null

    init {
        require(wsBaseUrl.isNotBlank()) { "wsBaseUrl must not be blank" }
        require(sessionId.isNotBlank()) { "sessionId must not be blank" }
        require(accessToken.isNotBlank()) { "accessToken must not be blank" }
    }

    fun connect() {
        if (closedByCaller.get()) return
        openSocket()
    }

    fun sendKeyRelay(wrappedKeyB64: String): Boolean {
        require(wrappedKeyB64.isNotBlank()) { "wrappedKeyB64 must not be blank" }
        val socket = activeSocket ?: return false
        val payload = gson.toJson(
            mapOf(
                "action" to "key-relay",
                "wrapped_key_b64" to wrappedKeyB64
            )
        )
        return socket.send(payload)
    }

    fun close() {
        if (closedByCaller.compareAndSet(false, true)) {
            activeSocket?.close(1000, "owner_closed")
            activeSocket = null
            scheduler.shutdownNow()
        }
    }

    internal fun buildConnectUrl(): String {
        val base = wsBaseUrl.trimEnd('/')
        val sep = if ('?' in base) "&" else "?"
        val encodedSession = URLEncoder.encode(sessionId, StandardCharsets.UTF_8.name())
        val encodedToken = URLEncoder.encode(accessToken, StandardCharsets.UTF_8.name())
        return "${base}${sep}session_id=${encodedSession}&role=owner&token=${encodedToken}"
    }

    private fun openSocket() {
        if (closedByCaller.get()) return
        val request = Request.Builder()
            .url(buildConnectUrl())
            .build()
        activeSocket = client.newWebSocket(request, SocketListener())
    }

    private fun scheduleReconnect() {
        if (closedByCaller.get()) return
        val attempt = reconnectAttempt.incrementAndGet()
        val shift = (attempt - 1).coerceAtMost(10)
        val delayMs = (initialBackoffMs shl shift).coerceAtMost(maxBackoffMs)
        listener.onReconnecting(attempt, delayMs)
        scheduler.schedule({
            if (!closedByCaller.get()) {
                openSocket()
            }
        }, delayMs, TimeUnit.MILLISECONDS)
    }

    private fun handleMessage(text: String) {
        val obj: JsonObject = try {
            JsonParser.parseString(text).asJsonObject
        } catch (_: Exception) {
            listener.onError("Received invalid WebSocket JSON.")
            return
        }
        val eventName = obj.get("event")?.asString ?: return
        when (eventName) {
            "session.paired" -> {
                val sid = obj.get("session_id")?.asString ?: sessionId
                val kioskId = obj.get("kiosk_id")?.asString.orEmpty()
                listener.onSessionPaired(SessionPairedEvent(sessionId = sid, kioskId = kioskId))
            }
            "kiosk.pubkey" -> {
                val pk = obj.get("pk_kiosk_b64")?.asString.orEmpty()
                val printerClass = obj.get("printer_class")?.asString ?: "Unknown"
                val printerName = obj.get("printer_name")?.asString ?: "Unknown printer"
                val rawTlsMode = obj.get("printer_tls_mode")
                    ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }
                    ?.asString
                    ?.trim()
                val printerTlsMode = rawTlsMode?.takeIf { it in ALLOWED_PRINTER_TLS_MODES }
                if (pk.isNotBlank()) {
                    listener.onKioskPubkey(
                        KioskPubkeyEvent(
                            pkKioskB64 = pk,
                            printerClass = printerClass,
                            printerName = printerName,
                            printerTlsMode = printerTlsMode
                        )
                    )
                }
            }
            "wipe.attested" -> {
                val wipedBytes = obj.get("wiped_bytes")?.asLong ?: 0L
                val verifiedZero = obj.get("verified_zero")?.asBoolean ?: false
                val keyPinned = obj.get("key_pinned")?.asBoolean ?: false
                val bufferPinned = obj.get("buffer_pinned")?.asBoolean ?: false
                // sha256_hex is intentionally not stored or logged.
                obj.get("sha256_hex")
                listener.onWipeAttested(
                    WipeAttestedEvent(
                        wipedBytes = wipedBytes,
                        verifiedZero = verifiedZero,
                        keyPinned = keyPinned,
                        bufferPinned = bufferPinned
                    )
                )
            }
        }
    }

    private inner class SocketListener : WebSocketListener() {
        override fun onOpen(webSocket: WebSocket, response: Response) {
            reconnectAttempt.set(0)
            listener.onConnected()
        }

        override fun onMessage(webSocket: WebSocket, text: String) {
            handleMessage(text)
        }

        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            webSocket.close(1000, null)
        }

        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
            activeSocket = null
            if (!closedByCaller.get() && code != 1000) {
                scheduleReconnect()
            }
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            activeSocket = null
            if (closedByCaller.get()) return
            val code = response?.code
            if (code == 401 || code == 403 || code == 410) {
                closedByCaller.set(true)
                scheduler.shutdownNow()
                val reason = when (code) {
                    401 -> "WebSocket rejected (401): expired or invalid access token. Please sign in again."
                    403 -> "WebSocket rejected (403): wrong identity for this session."
                    else -> "WebSocket rejected (410): print session expired or already closed."
                }
                listener.onRejected(code, reason)
                return
            }
            scheduleReconnect()
        }
    }

    companion object {
        val ALLOWED_PRINTER_TLS_MODES: Set<String> = setOf(
            "ipps_pinned",
            "ipps_unpinned",
            "ipp_plaintext"
        )

        private fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
            .pingInterval(20, TimeUnit.SECONDS)
            .build()
    }
}
