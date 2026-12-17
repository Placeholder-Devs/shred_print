package com.zerotrace.vault.auth

import com.google.gson.Gson
import com.google.gson.JsonObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets

/**
 * Pure-JVM Cognito User Pool `USER_PASSWORD_AUTH` client with Slip Rule dev-header fallback support.
 */
class CognitoAuthClient(
    private val region: String = "ap-south-1",
    private val gson: Gson = Gson(),
    private val endpointOverride: String? = null
) {
    data class AuthSession(
        val userId: String,
        val idToken: String?,
        val accessToken: String?,
        val isDevAuth: Boolean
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
            AuthSession(
                userId = username.trim(),
                idToken = idToken,
                accessToken = accessToken,
                isDevAuth = false
            )
        } finally {
            conn.disconnect()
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
