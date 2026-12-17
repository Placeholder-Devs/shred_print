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
        val result = client.uploadEncryptedDocumentToVault(
            userId = "m4-gate-user",
            docId = "sample-m4",
            ciphertextEnvelope = payload,
            auth = VaultApiClient.AuthConfig(
                useDevAuthHeader = true,
                devUserId = "m4-gate-user"
            )
        )
        assertTrue(result.putStatusCode in 200..299)
        println("LIVE_UPLOAD_KEY=${result.key}")
    }
}
