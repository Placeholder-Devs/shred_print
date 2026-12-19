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

    data class SignUpResult(
        val userConfirmed: Boolean,
        val destination: String?
    )

    class AuthException(
        message: String,
        val errorType: String? = null
    ) : IOException(message)

    fun signInWithCognito(
        clientId: String,
        username: String,
        password: String
    ): AuthSession {
        require(clientId.isNotBlank()) { "Cognito App Client ID is required" }
        require(username.isNotBlank()) { "Username is required" }
        require(password.isNotEmpty()) { "Password is required" }

        val cleanedUsername = username.trim()
        val json = postJsonRpc(
            target = "InitiateAuth",
            payload = mapOf(
                "AuthFlow" to "USER_PASSWORD_AUTH",
                "ClientId" to clientId.trim(),
                "AuthParameters" to mapOf(
                    "USERNAME" to cleanedUsername,
                    "PASSWORD" to password
                )
            )
        )
        val authResult = json.get("AuthenticationResult")
            ?.takeIf { it.isJsonObject }
            ?.asJsonObject
            ?: throw AuthException("Cognito challenge required or missing AuthenticationResult")
        val idToken = authResult.get("IdToken")
            ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }
            ?.asString
        val accessToken = authResult.get("AccessToken")
            ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }
            ?.asString
        val sub = (idToken ?: accessToken)?.let { subFromJwt(it) }
            ?: throw AuthException("Cognito token is missing the 'sub' claim")
        return AuthSession(
            userId = sub,
            idToken = idToken,
            accessToken = accessToken,
            isDevAuth = false,
            username = cleanedUsername
        )
    }

    fun signUpWithCognito(
        clientId: String,
        username: String,
        email: String,
        password: String
    ): SignUpResult {
        require(clientId.isNotBlank()) { "Cognito App Client ID is required" }
        require(username.isNotBlank()) { "Username is required" }
        require(email.isNotBlank()) { "Email is required" }
        require(password.isNotEmpty()) { "Password is required" }

        val json = postJsonRpc(
            target = "SignUp",
            payload = mapOf(
                "ClientId" to clientId.trim(),
                "Username" to username.trim(),
                "Password" to password,
                "UserAttributes" to listOf(
                    mapOf("Name" to "email", "Value" to email.trim())
                )
            )
        )
        val userConfirmed = json.get("UserConfirmed")
            ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isBoolean }
            ?.asBoolean
            ?: false
        return SignUpResult(
            userConfirmed = userConfirmed,
            destination = extractDestination(json)
        )
    }

    fun confirmSignUp(
        clientId: String,
        username: String,
        confirmationCode: String
    ) {
        require(clientId.isNotBlank()) { "Cognito App Client ID is required" }
        require(username.isNotBlank()) { "Username is required" }
        require(confirmationCode.isNotBlank()) { "Confirmation code is required" }

        postJsonRpc(
            target = "ConfirmSignUp",
            payload = mapOf(
                "ClientId" to clientId.trim(),
                "Username" to username.trim(),
                "ConfirmationCode" to confirmationCode.trim()
            )
        )
    }

    fun resendConfirmationCode(
        clientId: String,
        username: String
    ): String? {
        require(clientId.isNotBlank()) { "Cognito App Client ID is required" }
        require(username.isNotBlank()) { "Username is required" }

        val json = postJsonRpc(
            target = "ResendConfirmationCode",
            payload = mapOf(
                "ClientId" to clientId.trim(),
                "Username" to username.trim()
            )
        )
        return extractDestination(json)
    }

    internal fun parseErrorType(respText: String): String? {
        if (respText.isBlank()) return null
        return try {
            val raw = gson.fromJson(respText, JsonObject::class.java)
                ?.get("__type")
                ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }
                ?.asString
                ?: return null
            raw.substringAfterLast('#').trim().takeIf { it.isNotEmpty() }
        } catch (_: Exception) {
            null
        }
    }

    private fun extractDestination(json: JsonObject): String? {
        val delivery = json.get("CodeDeliveryDetails")
            ?.takeIf { it.isJsonObject }
            ?.asJsonObject
            ?: return null
        return delivery.get("Destination")
            ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }
            ?.asString
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
    }

    private fun postJsonRpc(
        target: String,
        payload: Map<String, Any?>
    ): JsonObject {
        val url = endpointOverride ?: "https://cognito-idp.$region.amazonaws.com/"
        val bodyBytes = gson.toJson(payload).toByteArray(StandardCharsets.UTF_8)

        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 10_000
            readTimeout = 15_000
            setRequestProperty("Content-Type", "application/x-amz-json-1.1")
            setRequestProperty("X-Amz-Target", "AWSCognitoIdentityProviderService.$target")
            setFixedLengthStreamingMode(bodyBytes.size)
        }

        return try {
            conn.outputStream.use { it.write(bodyBytes) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val respText = stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() } ?: ""
            if (code !in 200..299) {
                val errorType = parseErrorType(respText)
                val suffix = errorType?.let { ": $it" } ?: ""
                throw AuthException("Cognito $target failed ($code)$suffix", errorType = errorType)
            }
            if (respText.isBlank()) {
                JsonObject()
            } else {
                try {
                    gson.fromJson(respText, JsonObject::class.java)
                        ?: throw AuthException("Cognito $target returned an empty response body")
                } catch (e: AuthException) {
                    throw e
                } catch (_: Exception) {
                    throw AuthException("Cognito $target returned an invalid JSON response")
                }
            }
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
