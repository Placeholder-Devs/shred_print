package com.zerotrace.vault.net

import com.google.gson.Gson
import com.google.gson.JsonObject
import com.zerotrace.vault.crypto.CryptoEnvelope
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets

class VaultApiClientTest {

    private lateinit var server: MockWebServer
    private val gson = Gson()

    @Volatile
    private var lastPresignAuthHeader: String? = null

    @Volatile
    private var lastPresignDevHeader: String? = null

    @Volatile
    private var lastPresignContentType: String? = null

    @Volatile
    private var lastPresignBody: VaultApiClient.PresignVaultRequest? = null

    @Volatile
    private var lastPutContentType: String? = null

    @Volatile
    private var lastPutBytes: ByteArray? = null

    @Volatile
    private var lastCreateSessionJson: String? = null

    @Volatile
    private var lastEphemeralPresignBody: VaultApiClient.PresignEphemeralRequest? = null

    @Volatile
    private var lastApproveAuthHeader: String? = null

    @Volatile
    private var lastApproveBody: VaultApiClient.ApproveSessionRequest? = null

    @Volatile
    private var lastDenyAuthHeader: String? = null

    @Volatile
    private var lastDenyBody: VaultApiClient.DenySessionRequest? = null

    @Before
    fun setUp() {
        server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path.orEmpty()
                return when {
                    path == "/v1/presign/vault" && request.method == "POST" -> {
                        lastPresignAuthHeader = request.getHeader("Authorization")
                        lastPresignDevHeader = request.getHeader("X-ZeroTrace-Dev-Auth")
                        lastPresignContentType = request.getHeader("Content-Type")

                        val reqJson = request.body.readUtf8()
                        val parsed = gson.fromJson(reqJson, VaultApiClient.PresignVaultRequest::class.java)
                        lastPresignBody = parsed

                        val key = "vault/${parsed.user_id}/${parsed.doc_id}.zt"
                        val presignUrl = server.url("/s3-mock/$key?X-Amz-Signature=mock").toString()
                        val resp = VaultApiClient.PresignVaultResponse(
                            url = presignUrl,
                            key = key,
                            operation = parsed.operation,
                            expires_in = 300
                        )
                        MockResponse()
                            .setResponseCode(200)
                            .addHeader("Content-Type", "application/json")
                            .setBody(gson.toJson(resp))
                    }

                    path == "/v1/sessions" && request.method == "POST" -> {
                        lastCreateSessionJson = request.body.readUtf8()
                        val resp = VaultApiClient.CreateSessionResponse(
                            session_id = "sess-abc",
                            code = "ZT9K2M4P",
                            status = "PENDING",
                            max_prints = 1,
                            remaining_prints = 1,
                            expires_at = 1_797_500_060L
                        )
                        MockResponse().setResponseCode(201)
                            .addHeader("Content-Type", "application/json")
                            .setBody(gson.toJson(resp))
                    }

                    path == "/v1/presign/ephemeral" && request.method == "POST" -> {
                        val parsed = gson.fromJson(
                            request.body.readUtf8(),
                            VaultApiClient.PresignEphemeralRequest::class.java
                        )
                        lastEphemeralPresignBody = parsed
                        val key = "ephemeral/${parsed.session_id}/${parsed.job_id}.zt"
                        val resp = VaultApiClient.PresignVaultResponse(
                            url = server.url("/s3-mock/$key?X-Amz-Signature=mock").toString(),
                            key = key,
                            operation = "PUT",
                            expires_in = 120
                        )
                        MockResponse().setResponseCode(200)
                            .addHeader("Content-Type", "application/json")
                            .setBody(gson.toJson(resp))
                    }

                    path.startsWith("/v1/sessions/") && path.endsWith("/approve") && request.method == "POST" -> {
                        lastApproveAuthHeader = request.getHeader("Authorization")
                        lastApproveBody = gson.fromJson(
                            request.body.readUtf8(),
                            VaultApiClient.ApproveSessionRequest::class.java
                        )
                        val sid = path.removePrefix("/v1/sessions/").removeSuffix("/approve")
                        val resp = VaultApiClient.ApproveSessionResponse(
                            session_id = sid,
                            status = "APPROVED",
                            owner_approved = true
                        )
                        MockResponse().setResponseCode(200)
                            .addHeader("Content-Type", "application/json")
                            .setBody(gson.toJson(resp))
                    }

                    path.startsWith("/v1/sessions/") && path.endsWith("/deny") && request.method == "POST" -> {
                        lastDenyAuthHeader = request.getHeader("Authorization")
                        lastDenyBody = gson.fromJson(
                            request.body.readUtf8(),
                            VaultApiClient.DenySessionRequest::class.java
                        )
                        val sid = path.removePrefix("/v1/sessions/").removeSuffix("/deny")
                        val resp = VaultApiClient.DenySessionResponse(
                            session_id = sid,
                            status = "DENIED",
                            owner_approved = false
                        )
                        MockResponse().setResponseCode(200)
                            .addHeader("Content-Type", "application/json")
                            .setBody(gson.toJson(resp))
                    }

                    path.startsWith("/s3-mock/") && request.method == "PUT" -> {
                        lastPutContentType = request.getHeader("Content-Type")
                        lastPutBytes = request.body.readByteArray()
                        MockResponse().setResponseCode(200)
                    }

                    else -> MockResponse().setResponseCode(404)
                }
            }
        }
        server.start()
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    @Test
    fun presignAndPutWithSlipRuleDevAuthSerializesExactCiphertext() {
        val baseUrl = server.url("/").toString().trimEnd('/')
        val client = VaultApiClient(baseUrl)

        val pdfBytes = javaClass.getResourceAsStream("/sample.pdf")?.use { it.readBytes() }
            ?: "%PDF-1.4\n%%EOF\n".toByteArray(StandardCharsets.US_ASCII)
        val encrypted = CryptoEnvelope.encrypt(pdfBytes)
        val expectedEnvelope = encrypted.envelope.copyOf()

        try {
            val result = client.uploadEncryptedDocumentToVault(
                userId = "user-123",
                docId = "doc-abc",
                ciphertextEnvelope = encrypted.envelope,
                auth = VaultApiClient.AuthConfig(
                    useDevAuthHeader = true,
                    devUserId = "user-123"
                )
            )

            assertEquals("vault/user-123/doc-abc.zt", result.key)
            assertEquals(200, result.putStatusCode)
            assertEquals(expectedEnvelope.size, result.uploadedBytes)

            assertEquals("application/json", lastPresignContentType)
            assertEquals("user-123", lastPresignDevHeader)
            assertNull("Bearer token must not be sent in Slip Rule mode", lastPresignAuthHeader)

            val req = requireNotNull(lastPresignBody)
            assertEquals("user-123", req.user_id)
            assertEquals("doc-abc", req.doc_id)
            assertEquals("PUT", req.operation)
            assertEquals("application/octet-stream", req.content_type)

            assertEquals("application/octet-stream", lastPutContentType)
            assertArrayEquals(expectedEnvelope, lastPutBytes)
        } finally {
            encrypted.wipeAll()
        }
    }

    @Test
    fun presignWithCognitoJwtSendsBearerHeader() {
        val baseUrl = server.url("/").toString().trimEnd('/')
        val client = VaultApiClient(baseUrl)

        val resp = client.requestVaultPresign(
            userId = "user-jwt",
            docId = "doc-xyz",
            auth = VaultApiClient.AuthConfig(
                useDevAuthHeader = false,
                jwtToken = "eyJhbGciOiJSUzI1NiJ9.mock.sig"
            )
        )

        assertEquals("vault/user-jwt/doc-xyz.zt", resp.key)
        assertEquals("Bearer eyJhbGciOiJSUzI1NiJ9.mock.sig", lastPresignAuthHeader)
        assertNull("Dev auth header must not be sent in Cognito JWT mode", lastPresignDevHeader)
    }

    @Test
    fun printPassCreatesSessionThenUploadsToEphemeralOnly() {
        val client = VaultApiClient(server.url("/").toString().trimEnd('/'))
        val encrypted = CryptoEnvelope.encrypt("print me once".toByteArray(StandardCharsets.UTF_8))
        val expected = encrypted.envelope.copyOf()
        try {
            val pass = client.createPrintPass(
                ownerId = "user-123",
                ciphertextEnvelope = encrypted.envelope,
                auth = VaultApiClient.AuthConfig(useDevAuthHeader = true, devUserId = "user-123")
            )
            assertEquals("sess-abc", pass.sessionId)
            assertEquals("ZT9K2M4P", pass.code)
            assertEquals("ephemeral/sess-abc/job-1.zt", pass.ephemeralKey)
            assertEquals(200, pass.putStatusCode)
            assertArrayEquals(expected, lastPutBytes)

            // Server assigns the ephemeral key and default TTL: client sends neither.
            val createJson = gson.fromJson(requireNotNull(lastCreateSessionJson), JsonObject::class.java)
            assertEquals("user-123", createJson.get("owner_id").asString)
            assertTrue(!createJson.has("ephemeral_key"))
            assertTrue(!createJson.has("ttl_seconds"))
            assertTrue(!createJson.has("doc_key"))
            assertEquals("sess-abc", requireNotNull(lastEphemeralPresignBody).session_id)
            assertEquals("PUT", requireNotNull(lastEphemeralPresignBody).operation)
            // Nothing touched the cloud vault.
            assertNull(lastPresignBody)
        } finally {
            encrypted.wipeAll()
        }
    }

    @Test
    fun optionalLiveUploadIfOutputsJsonExists() {
        val outputsFile = listOf(
            File("outputs.json"),
            File("../outputs.json"),
            File("../../outputs.json")
        ).firstOrNull { it.exists() }

        if (outputsFile == null) {
            println("LIVE_UPLOAD_SKIPPED: outputs.json not present yet; local mock HTTP server verified.")
            return
        }

        val json = gson.fromJson(outputsFile.readText(StandardCharsets.UTF_8), JsonObject::class.java)
        val stackObj = json.entrySet().firstOrNull()?.value?.asJsonObject
        val httpApiUrl = json.get("HttpApiUrl")?.asString
            ?: stackObj?.get("HttpApiUrl")?.asString

        if (httpApiUrl.isNullOrBlank()) {
            println("LIVE_UPLOAD_SKIPPED: HttpApiUrl not found in ${outputsFile.absolutePath}")
            return
        }

        val ztFile = File("/tmp/zt_m4_sample.zt")
        val payload = if (ztFile.exists()) {
            ztFile.readBytes()
        } else {
            val pdfBytes = javaClass.getResourceAsStream("/sample.pdf")?.use { it.readBytes() }
                ?: error("Missing /sample.pdf")
            CryptoEnvelope.encrypt(pdfBytes).let { enc ->
                enc.envelope.copyOf().also { enc.wipeAll() }
            }
        }

        val client = VaultApiClient(httpApiUrl)
        val result = client.createPrintPass(
            ownerId = "m4-gate-user",
            ciphertextEnvelope = payload,
            auth = VaultApiClient.AuthConfig(
                useDevAuthHeader = true,
                devUserId = "m4-gate-user"
            )
        )
        assertTrue(result.putStatusCode in 200..299)
        println("LIVE_PRINT_PASS_CODE=${result.code} KEY=${result.ephemeralKey}")
    }

    @Test
    fun approveAndDenySessionSendBearerIdTokenAndOwnerId() {
        val client = VaultApiClient(server.url("/").toString())
        val auth = VaultApiClient.AuthConfig(
            useDevAuthHeader = false,
            jwtToken = "id-token-xyz"
        )

        val approveResp = client.approveSession(
            sessionId = "sess-123",
            request = VaultApiClient.ApproveSessionRequest(owner_id = "sub-owner-1"),
            auth = auth
        )
        assertEquals("sess-123", approveResp.session_id)
        assertEquals("APPROVED", approveResp.status)
        assertTrue(approveResp.owner_approved)
        assertEquals("Bearer id-token-xyz", lastApproveAuthHeader)
        assertEquals("sub-owner-1", lastApproveBody?.owner_id)

        val denyResp = client.denySession(
            sessionId = "sess-123",
            request = VaultApiClient.DenySessionRequest(owner_id = "sub-owner-1"),
            auth = auth
        )
        assertEquals("sess-123", denyResp.session_id)
        assertEquals("DENIED", denyResp.status)
        assertEquals(false, denyResp.owner_approved)
        assertEquals("Bearer id-token-xyz", lastDenyAuthHeader)
        assertEquals("sub-owner-1", lastDenyBody?.owner_id)
    }
}
