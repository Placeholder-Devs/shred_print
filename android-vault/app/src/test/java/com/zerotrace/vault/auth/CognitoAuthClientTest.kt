package com.zerotrace.vault.auth

import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class CognitoAuthClientTest {

    private fun fakeJwt(payloadJson: String): String {
        val enc = Base64.getUrlEncoder().withoutPadding()
        val header = enc.encodeToString("""{"alg":"RS256"}""".toByteArray(StandardCharsets.UTF_8))
        val payload = enc.encodeToString(payloadJson.toByteArray(StandardCharsets.UTF_8))
        return "$header.$payload.sig"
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
}
