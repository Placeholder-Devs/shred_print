package com.zerotrace.vault.auth

import com.google.gson.Gson
import com.google.gson.JsonObject
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class CognitoAuthClientTest {

    private val gson = Gson()

    private fun fakeJwt(payloadJson: String): String {
        val enc = Base64.getUrlEncoder().withoutPadding()
        val header = enc.encodeToString("""{"alg":"RS256"}""".toByteArray(StandardCharsets.UTF_8))
        val payload = enc.encodeToString(payloadJson.toByteArray(StandardCharsets.UTF_8))
        return "$header.$payload.sig"
    }

    private fun withServer(block: (MockWebServer, CognitoAuthClient) -> Unit) {
        val server = MockWebServer()
        server.start()
        try {
            val client = CognitoAuthClient(endpointOverride = server.url("/").toString())
            block(server, client)
        } finally {
            server.shutdown()
        }
    }

    private fun expectAuthException(block: () -> Unit): CognitoAuthClient.AuthException {
        return try {
            block()
            fail("Expected AuthException")
            throw AssertionError("Unreachable")
        } catch (e: CognitoAuthClient.AuthException) {
            e
        }
    }

    @Test
    fun cognitoSessionUsesSubClaimNotUsername() {
        // The backend authorizes on the JWT `sub`; using the username would 403 every call.
        val server = MockWebServer()
        val idToken = fakeJwt("""{"sub":"7f3c-uuid-sub","cognito:username":"alice"}""")
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{"AuthenticationResult":{"IdToken":"$idToken","AccessToken":"acc"}}"""
            )
        )
        server.start()
        try {
            val session = CognitoAuthClient(endpointOverride = server.url("/").toString())
                .signInWithCognito("client-id", "alice", "Passw0rd!")
            assertEquals("7f3c-uuid-sub", session.userId)
            assertEquals("alice", session.username)
            assertFalse(session.isDevAuth)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun subFromJwtHandlesMalformedTokens() {
        val client = CognitoAuthClient()
        assertEquals("abc", client.subFromJwt(fakeJwt("""{"sub":"abc"}""")))
        assertNull(client.subFromJwt("not-a-jwt"))
        assertNull(client.subFromJwt(fakeJwt("""{"email":"x@y.z"}""")))
        assertNull(client.subFromJwt("a.%%%.c"))
    }

    @Test
    fun signUpSendsExpectedHeadersAndBodyAndParsesDestination() = withServer { server, client ->
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{"UserConfirmed":false,"CodeDeliveryDetails":{"Destination":"a***@g***"}}"""
            )
        )
        val result = client.signUpWithCognito(" client-id ", " alice_1 ", " alice@example.com ", " Passw0rd! ")
        assertFalse(result.userConfirmed)
        assertEquals("a***@g***", result.destination)

        val req = server.takeRequest()
        assertEquals("AWSCognitoIdentityProviderService.SignUp", req.getHeader("X-Amz-Target"))
        assertEquals("application/x-amz-json-1.1", req.getHeader("Content-Type"))

        val body = gson.fromJson(req.body.readUtf8(), JsonObject::class.java)
        assertEquals("client-id", body.get("ClientId").asString)
        assertEquals("alice_1", body.get("Username").asString)
        // Password must NOT be trimmed.
        assertEquals(" Passw0rd! ", body.get("Password").asString)
        val attrs = body.getAsJsonArray("UserAttributes")
        assertEquals(1, attrs.size())
        assertEquals("email", attrs[0].asJsonObject.get("Name").asString)
        assertEquals("alice@example.com", attrs[0].asJsonObject.get("Value").asString)
    }

    @Test
    fun signUpHandlesAutoConfirmedWithoutDeliveryDetails() = withServer { server, client ->
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"UserConfirmed":true}"""))
        val result = client.signUpWithCognito("client-id", "alice", "alice@example.com", "Passw0rd!")
        assertTrue(result.userConfirmed)
        assertNull(result.destination)
    }

    @Test
    fun confirmSignUpSendsExpectedHeadersAndBody() = withServer { server, client ->
        server.enqueue(MockResponse().setResponseCode(200).setBody("{}"))
        client.confirmSignUp(" client-id ", " alice ", " 123456 ")

        val req = server.takeRequest()
        assertEquals("AWSCognitoIdentityProviderService.ConfirmSignUp", req.getHeader("X-Amz-Target"))
        assertEquals("application/x-amz-json-1.1", req.getHeader("Content-Type"))

        val body = gson.fromJson(req.body.readUtf8(), JsonObject::class.java)
        assertEquals("client-id", body.get("ClientId").asString)
        assertEquals("alice", body.get("Username").asString)
        assertEquals("123456", body.get("ConfirmationCode").asString)
        assertEquals(3, body.keySet().size)
    }

    @Test
    fun resendConfirmationCodeParsesMaskedDestinationAndNullWhenAbsent() = withServer { server, client ->
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{"CodeDeliveryDetails":{"Destination":"a***@e***"}}"""
            )
        )
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{}"""))

        val first = client.resendConfirmationCode(" client-id ", " alice ")
        assertEquals("a***@e***", first)
        val req1 = server.takeRequest()
        assertEquals("AWSCognitoIdentityProviderService.ResendConfirmationCode", req1.getHeader("X-Amz-Target"))
        assertEquals("application/x-amz-json-1.1", req1.getHeader("Content-Type"))
        val body1 = gson.fromJson(req1.body.readUtf8(), JsonObject::class.java)
        assertEquals("client-id", body1.get("ClientId").asString)
        assertEquals("alice", body1.get("Username").asString)
        assertEquals(2, body1.keySet().size)

        val second = client.resendConfirmationCode("client-id", "alice")
        assertNull(second)
    }

    @Test
    fun parseErrorTypeHandlesPrefixedBareAndInvalidPayloads() {
        val client = CognitoAuthClient()
        assertEquals(
            "UsernameExistsException",
            client.parseErrorType("""{"__type":"com.amazonaws.cognito.identityprovider#UsernameExistsException","message":"exists"}""")
        )
        assertEquals(
            "CodeMismatchException",
            client.parseErrorType("""{"__type":"CodeMismatchException"}""")
        )
        assertNull(client.parseErrorType("""{"__type":"prefix#"}"""))
        assertNull(client.parseErrorType("""{"message":"no type"}"""))
        assertNull(client.parseErrorType("not json"))
        assertNull(client.parseErrorType(""))
        assertNull(client.parseErrorType("[]"))
    }

    @Test
    fun signUpAndConfirmErrorsExposeErrorTypeWithoutLeakingBody() = withServer { server, client ->
        server.enqueue(
            MockResponse().setResponseCode(400).setBody(
                """{"__type":"com.amazonaws.cognito.identityprovider#UsernameExistsException","message":"secret-detail-123"}"""
            )
        )
        val signUpErr = expectAuthException {
            client.signUpWithCognito("client-id", "alice", "alice@example.com", "SuperSecret9")
        }
        assertEquals("UsernameExistsException", signUpErr.errorType)
        assertTrue(signUpErr.message!!.contains("UsernameExistsException"))
        assertFalse(signUpErr.message!!.contains("secret-detail-123"))
        assertFalse(signUpErr.message!!.contains("SuperSecret9"))

        server.enqueue(
            MockResponse().setResponseCode(400).setBody(
                """{"__type":"CodeMismatchException","message":"raw-code-body"}"""
            )
        )
        val confirmErr = expectAuthException {
            client.confirmSignUp("client-id", "alice", "999999")
        }
        assertEquals("CodeMismatchException", confirmErr.errorType)
        assertFalse(confirmErr.message!!.contains("raw-code-body"))
        assertFalse(confirmErr.message!!.contains("999999"))
    }

    @Test
    fun nonJsonServerErrorHasNullErrorTypeAndDoesNotLeakBody() = withServer { server, client ->
        server.enqueue(MockResponse().setResponseCode(500).setBody("internal-stack-trace-xyz"))
        val err = expectAuthException {
            client.resendConfirmationCode("client-id", "alice")
        }
        assertNull(err.errorType)
        assertTrue(err.message!!.contains("500"))
        assertFalse(err.message!!.contains("internal-stack-trace-xyz"))
    }

    @Test
    fun signInUserNotConfirmedAndMissingAuthResultDoNotLeakSecrets() = withServer { server, client ->
        server.enqueue(
            MockResponse().setResponseCode(400).setBody(
                """{"__type":"UserNotConfirmedException","message":"User is not confirmed."}"""
            )
        )
        val notConfirmed = expectAuthException {
            client.signInWithCognito("client-id", "alice", "MySecretPass1")
        }
        assertEquals("UserNotConfirmedException", notConfirmed.errorType)
        assertFalse(notConfirmed.message!!.contains("MySecretPass1"))
        assertFalse(notConfirmed.message!!.contains("User is not confirmed."))

        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{"ChallengeName":"SMS_MFA","Session":"sensitive-session-token"}"""
            )
        )
        val challengeErr = expectAuthException {
            client.signInWithCognito("client-id", "alice", "MySecretPass1")
        }
        assertNull(challengeErr.errorType)
        assertFalse(challengeErr.message!!.contains("sensitive-session-token"))
        assertFalse(challengeErr.message!!.contains("MySecretPass1"))
    }
}
