package com.zerotrace.vault.auth

import com.google.gson.Gson
import com.google.gson.JsonObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Pure-JVM Cognito User Pool `USER_PASSWORD_AUTH` client with Slip Rule dev-header fallback support.
 */
class CognitoAuthClient(
    private val region: String = "ap-south-1",
    private val gson: Gson = Gson(),
    private val endpointOverride: String? = null
) {
    /**
     * [userId] is the identity the backend checks: the Cognito `sub` claim for JWT
     * sessions (API Gateway passes `sub` to ApiFn), or the dev user id in Slip Rule mode.
     */
    data class AuthSession(
        val userId: String,
        val idToken: String?,
        val accessToken: String?,
        val isDevAuth: Boolean,
        val username: String = userId
    )

    class AuthException(message: String) : IOException(message)

    fun signInWithCognito(
        clientId: String,
        username: String,
        password: String
    ): AuthSession {
        require(clientId.isNotBlank()) { "Cognito App Client ID is required" }
        require(username.isNotBlank()) { "Username is required" }
        require(password.isNotEmpty()) { "Password is required" }

        val url = endpointOverride ?: "https://cognito-idp.$region.amazonaws.com/"
        val payload = mapOf(
            "AuthFlow" to "USER_PASSWORD_AUTH",
            "ClientId" to clientId.trim(),
            "AuthParameters" to mapOf(
                "USERNAME" to username.trim(),
                "PASSWORD" to password
            )
        )
        val bodyBytes = gson.toJson(payload).toByteArray(StandardCharsets.UTF_8)

        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 10_000
            readTimeout = 15_000
            setRequestProperty("Content-Type", "application/x-amz-json-1.1")
            setRequestProperty("X-Amz-Target", "AWSCognitoIdentityProviderService.InitiateAuth")
            setFixedLengthStreamingMode(bodyBytes.size)
        }

        return try {
            conn.outputStream.use { it.write(bodyBytes) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val respText = stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() } ?: ""
            if (code !in 200..299) {
                throw AuthException("Cognito InitiateAuth failed ($code): $respText")
            }
            val json = gson.fromJson(respText, JsonObject::class.java)
            val authResult = json.getAsJsonObject("AuthenticationResult")
                ?: throw AuthException("Cognito challenge required or missing AuthenticationResult: $respText")
            val idToken = authResult.get("IdToken")?.asString
            val accessToken = authResult.get("AccessToken")?.asString
            val sub = (idToken ?: accessToken)?.let { subFromJwt(it) }
                ?: throw AuthException("Cognito token is missing the 'sub' claim")
            AuthSession(
                userId = sub,
                idToken = idToken,
                accessToken = accessToken,
                isDevAuth = false,
                username = username.trim()
            )
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Reads the `sub` claim from a JWT payload. No signature check: the token came
     * straight from Cognito over TLS, and API Gateway verifies it on every call.
     */
    fun subFromJwt(jwt: String): String? {
        val parts = jwt.split('.')
        if (parts.size < 2) return null
        return try {
            val payload = String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
            gson.fromJson(payload, JsonObject::class.java)?.get("sub")?.asString?.takeIf { it.isNotBlank() }
        } catch (e: Exception) {
            null
        }
    }

    fun signInWithSlipRuleDevAuth(devUserId: String): AuthSession {
        val cleaned = devUserId.trim()
        require(cleaned.isNotEmpty()) { "Dev Auth user_id must not be blank" }
        return AuthSession(
            userId = cleaned,
            idToken = null,
            accessToken = null,
            isDevAuth = true
        )
    }
}
