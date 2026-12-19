package com.zerotrace.vault.net

import com.google.gson.Gson
import com.zerotrace.vault.receipt.DestructionReceipt
import com.zerotrace.vault.receipt.ReceiptParser
import com.zerotrace.vault.receipt.ReceiptPublicKey
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets

/**
 * HTTP client for destruction receipts and KMS public key lookup.
 * Uses the same base URL and [VaultApiClient.AuthConfig] pattern as [VaultApiClient].
 */
class ReceiptApiClient(
    baseUrl: String,
    private val gson: Gson = Gson(),
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 15_000
) {
    private val normalizedBaseUrl: String = baseUrl.trimEnd('/')

    class ReceiptNotReadyException(
        val responseBody: String
    ) : IOException("Receipt not ready (409)")

    private data class PublicKeyResponseDto(
        val kms_key_id: String,
        val signing_algorithm: String,
        val public_key_spki_b64: String
    )

    sealed class ReceiptFetchResult {
        data class Success(val receipt: DestructionReceipt) : ReceiptFetchResult()
        object NotReadyTimeout : ReceiptFetchResult()
        data class Error(val statusCode: Int, val message: String) : ReceiptFetchResult()
    }

    fun getReceipt(
        sessionId: String,
        auth: VaultApiClient.AuthConfig
    ): DestructionReceipt {
        val (code, body) = getRaw("/v1/sessions/$sessionId/receipt", auth)
        if (code == 409 && body.contains("receipt_not_ready")) {
            throw ReceiptNotReadyException(body)
        }
        if (code !in 200..299) {
            throw VaultApiClient.VaultApiException(code, body)
        }
        return ReceiptParser.parse(body)
    }

    fun getPublicKey(auth: VaultApiClient.AuthConfig): ReceiptPublicKey {
        val (code, body) = getRaw("/v1/receipts/public-key", auth)
        if (code !in 200..299) {
            throw VaultApiClient.VaultApiException(code, body)
        }
        val dto = gson.fromJson(body, PublicKeyResponseDto::class.java)
        return ReceiptPublicKey(
            kmsKeyId = dto.kms_key_id,
            signingAlgorithm = dto.signing_algorithm,
            publicKeySpkiB64 = dto.public_key_spki_b64
        )
    }

    fun fetchReceiptWithRetry(
        sessionId: String,
        auth: VaultApiClient.AuthConfig,
        retryIntervalMs: Long = 2_000L,
        maxWaitMs: Long = 60_000L,
        clockMs: () -> Long = { System.currentTimeMillis() },
        sleepFn: (Long) -> Unit = { Thread.sleep(it) },
        isCancelled: () -> Boolean = { false }
    ): ReceiptFetchResult {
        val startMs = clockMs()
        while (!isCancelled()) {
            try {
                val receipt = getReceipt(sessionId, auth)
                return ReceiptFetchResult.Success(receipt)
            } catch (_: ReceiptNotReadyException) {
                val elapsed = clockMs() - startMs
                if (elapsed >= maxWaitMs) {
                    return ReceiptFetchResult.NotReadyTimeout
                }
                try {
                    sleepFn(retryIntervalMs)
                } catch (_: InterruptedException) {
                    return ReceiptFetchResult.NotReadyTimeout
                }
            } catch (e: VaultApiClient.VaultApiException) {
                val msg = when (e.statusCode) {
                    403 -> "Access denied (403): you are not authorized to view this receipt."
                    404 -> "Receipt not found (404) for this print session."
                    else -> "Failed to load receipt (HTTP ${e.statusCode})."
                }
                return ReceiptFetchResult.Error(e.statusCode, msg)
            } catch (e: Exception) {
                return ReceiptFetchResult.Error(-1, "Failed to load receipt: ${e.message ?: "network error"}")
            }
        }
        return ReceiptFetchResult.NotReadyTimeout
    }

    private fun getRaw(
        path: String,
        auth: VaultApiClient.AuthConfig
    ): Pair<Int, String> {
        val endpoint = "$normalizedBaseUrl$path"
        val (authHeaderName, authHeaderValue) = auth.headerPair()
        val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = connectTimeoutMs
            readTimeout = readTimeoutMs
            setRequestProperty("Accept", "application/json")
            setRequestProperty(authHeaderName, authHeaderValue)
        }
        return try {
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val body = stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() } ?: ""
            code to body
        } finally {
            conn.disconnect()
        }
    }
}
