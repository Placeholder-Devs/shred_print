package com.zerotrace.vault.net

import com.google.gson.Gson
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets

/**
 * Pure-JVM HTTP client for ZeroTrace API Gateway v2 endpoints and S3 presigned PUT uploads.
 */
class VaultApiClient(
    private val baseUrl: String,
    private val gson: Gson = Gson(),
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 15_000
) {
    private val normalizedBaseUrl: String = baseUrl.trimEnd('/')

    data class AuthConfig(
        val useDevAuthHeader: Boolean,
        val devUserId: String? = null,
        val jwtToken: String? = null
    ) {
        fun headerPair(): Pair<String, String> {
            return if (useDevAuthHeader) {
                val uid = devUserId?.trim().orEmpty()
                require(uid.isNotEmpty()) { "devUserId must not be blank when useDevAuthHeader=true" }
                "X-ZeroTrace-Dev-Auth" to uid
            } else {
                val token = jwtToken?.trim().orEmpty()
                require(token.isNotEmpty()) { "jwtToken must not be blank when useDevAuthHeader=false" }
                "Authorization" to "Bearer $token"
            }
        }
    }

    data class PresignVaultRequest(
        val user_id: String,
        val doc_id: String,
        val operation: String = "PUT",
        val content_type: String = "application/octet-stream"
    )

    data class PresignVaultResponse(
        val url: String,
        val key: String,
        val operation: String,
        val expires_in: Int
    )

    /**
     * The ephemeral object key is assigned by the server in [requestEphemeralPresign];
     * omit [ttl_seconds] to use the stack default (CDK context `printTtlSec`).
     * Gson skips null fields.
     */
    data class CreateSessionRequest(
        val owner_id: String,
        val doc_key: String? = null,
        val ttl_seconds: Int? = null,
        val max_attempts: Int = 5
    )

    data class PresignEphemeralRequest(
        val session_id: String,
        val job_id: String,
        val operation: String = "PUT",
        val content_type: String = "application/octet-stream"
    )

    /** Result of [createPrintPass]: show [code] to the user; ciphertext is in S3 ephemeral/. */
    data class PrintPassResult(
        val sessionId: String,
        val code: String,
        val expiresAt: Long,
        val ephemeralKey: String,
        val putStatusCode: Int,
        val uploadedBytes: Int
    )

    data class CreateSessionResponse(
        val session_id: String,
        val code: String,
        val status: String,
        val max_prints: Int,
        val remaining_prints: Int,
        val expires_at: Long
    )

    data class ApproveSessionRequest(
        val owner_id: String,
        val ephemeral_key: String? = null
    )

    data class ApproveSessionResponse(
        val session_id: String,
        val status: String,
        val owner_approved: Boolean
    )

    data class DenySessionRequest(
        val owner_id: String
    )

    data class DenySessionResponse(
        val session_id: String,
        val status: String,
        val owner_approved: Boolean
    )

    data class VaultUploadResult(
        val key: String,
        val presignedUrl: String,
        val putStatusCode: Int,
        val uploadedBytes: Int
    )

    class VaultApiException(
        val statusCode: Int,
        val responseBody: String,
        message: String = "HTTP $statusCode: $responseBody"
    ) : IOException(message)

    fun requestVaultPresign(
        userId: String,
        docId: String,
        auth: AuthConfig,
        operation: String = "PUT",
        contentType: String = "application/octet-stream"
    ): PresignVaultResponse {
        val payload = PresignVaultRequest(
            user_id = userId,
            doc_id = docId,
            operation = operation,
            content_type = contentType
        )
        return postJson(
            path = "/v1/presign/vault",
            body = payload,
            auth = auth,
            responseClass = PresignVaultResponse::class.java
        )
    }

    fun uploadCiphertextToPresignedUrl(
        presignedUrl: String,
        ciphertextEnvelope: ByteArray,
        contentType: String = "application/octet-stream"
    ): Int {
        val conn = (URL(presignedUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "PUT"
            doOutput = true
            connectTimeout = connectTimeoutMs
            readTimeout = readTimeoutMs
            setRequestProperty("Content-Type", contentType)
            setFixedLengthStreamingMode(ciphertextEnvelope.size)
        }
        return try {
            conn.outputStream.use { out ->
                out.write(ciphertextEnvelope)
                out.flush()
            }
            val code = conn.responseCode
            val body = readResponseBody(conn, code)
            if (code !in 200..299) {
                throw VaultApiException(code, body, "Presigned S3 PUT failed with HTTP $code: $body")
            }
            code
        } finally {
            conn.disconnect()
        }
    }

    fun uploadEncryptedDocumentToVault(
        userId: String,
        docId: String,
        ciphertextEnvelope: ByteArray,
        auth: AuthConfig
    ): VaultUploadResult {
        val presign = requestVaultPresign(
            userId = userId,
            docId = docId,
            auth = auth,
            operation = "PUT",
            contentType = "application/octet-stream"
        )
        val status = uploadCiphertextToPresignedUrl(
            presignedUrl = presign.url,
            ciphertextEnvelope = ciphertextEnvelope,
            contentType = "application/octet-stream"
        )
        return VaultUploadResult(
            key = presign.key,
            presignedUrl = presign.url,
            putStatusCode = status,
            uploadedBytes = ciphertextEnvelope.size
        )
    }

    /** Owner-only presigned PUT for the session's ephemeral ciphertext (key recorded server-side). */
    fun requestEphemeralPresign(
        sessionId: String,
        jobId: String,
        auth: AuthConfig,
        contentType: String = "application/octet-stream"
    ): PresignVaultResponse {
        return postJson(
            path = "/v1/presign/ephemeral",
            body = PresignEphemeralRequest(session_id = sessionId, job_id = jobId, content_type = contentType),
            auth = auth,
            responseClass = PresignVaultResponse::class.java
        )
    }

    /**
     * Phone-Only Vault print flow: create a single-use session, get an owner-scoped
     * presigned PUT under `ephemeral/<session_id>/`, and upload the ciphertext.
     * The plaintext document never leaves the phone and nothing is written to `vault/`.
     */
    fun createPrintPass(
        ownerId: String,
        ciphertextEnvelope: ByteArray,
        auth: AuthConfig,
        jobId: String = "job-1",
        ttlSeconds: Int? = null
    ): PrintPassResult {
        val session = createSession(CreateSessionRequest(owner_id = ownerId, ttl_seconds = ttlSeconds), auth)
        val presign = requestEphemeralPresign(session.session_id, jobId, auth)
        val status = uploadCiphertextToPresignedUrl(presign.url, ciphertextEnvelope)
        return PrintPassResult(
            sessionId = session.session_id,
            code = session.code,
            expiresAt = session.expires_at,
            ephemeralKey = presign.key,
            putStatusCode = status,
            uploadedBytes = ciphertextEnvelope.size
        )
    }

    fun createSession(
        request: CreateSessionRequest,
        auth: AuthConfig
    ): CreateSessionResponse {
        return postJson(
            path = "/v1/sessions",
            body = request,
            auth = auth,
            responseClass = CreateSessionResponse::class.java
        )
    }

    fun approveSession(
        sessionId: String,
        request: ApproveSessionRequest,
        auth: AuthConfig
    ): ApproveSessionResponse {
        return postJson(
            path = "/v1/sessions/$sessionId/approve",
            body = request,
            auth = auth,
            responseClass = ApproveSessionResponse::class.java
        )
    }

    fun denySession(
        sessionId: String,
        request: DenySessionRequest,
        auth: AuthConfig
    ): DenySessionResponse {
        return postJson(
            path = "/v1/sessions/$sessionId/deny",
            body = request,
            auth = auth,
            responseClass = DenySessionResponse::class.java
        )
    }

    private fun <T> postJson(
        path: String,
        body: Any,
        auth: AuthConfig,
        responseClass: Class<T>
    ): T {
        val endpoint = "$normalizedBaseUrl$path"
        val jsonBytes = gson.toJson(body).toByteArray(StandardCharsets.UTF_8)
        val (authHeaderName, authHeaderValue) = auth.headerPair()

        val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = connectTimeoutMs
            readTimeout = readTimeoutMs
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("Accept", "application/json")
            setRequestProperty(authHeaderName, authHeaderValue)
            setFixedLengthStreamingMode(jsonBytes.size)
        }
        return try {
            conn.outputStream.use { out ->
                out.write(jsonBytes)
                out.flush()
            }
            val code = conn.responseCode
            val respText = readResponseBody(conn, code)
            if (code !in 200..299) {
                throw VaultApiException(code, respText)
            }
            gson.fromJson(respText, responseClass)
        } finally {
            conn.disconnect()
        }
    }

    private fun readResponseBody(conn: HttpURLConnection, code: Int): String {
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        return stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() } ?: ""
    }
}
