package com.zerotrace.vault.crypto

import com.google.gson.Gson
import com.google.gson.JsonObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.AEADBadTagException

class CryptoEnvelopeTest {

    private fun resolveRepoDocsFile(name: String): File {
        val candidates = listOf(
            File("docs/$name"),
            File("../docs/$name"),
            File("../../docs/$name")
        )
        return candidates.firstOrNull { it.exists() }
            ?: error("Could not locate docs/$name from working dir ${File(".").absolutePath}")
    }

    @Test
    fun matchesFrozenDay1TestVectorByteForByte() {
        val vectorFile = resolveRepoDocsFile("test_vector.json")
        val json = Gson().fromJson(vectorFile.readText(StandardCharsets.UTF_8), JsonObject::class.java)

        val key = CryptoEnvelope.fromHex(json.get("key_hex").asString)
        val nonce = CryptoEnvelope.fromHex(json.get("nonce_hex").asString)
        val plaintextUtf8 = json.get("plaintext_utf8").asString
        val plaintextHex = json.get("plaintext_hex").asString
        val expectedEnvelopeHex = json.get("envelope_hex").asString
        val expectedEnvelope = CryptoEnvelope.fromHex(expectedEnvelopeHex)

        val plaintext = plaintextUtf8.toByteArray(StandardCharsets.UTF_8)
        assertEquals(plaintextHex, CryptoEnvelope.toHex(plaintext))

        val actualEnvelope = CryptoEnvelope.encryptWithKeyAndNonce(plaintext, key, nonce)
        assertEquals(json.get("envelope_bytes").asInt, actualEnvelope.size)
        assertEquals(expectedEnvelopeHex, CryptoEnvelope.toHex(actualEnvelope))
        assertArrayEquals(expectedEnvelope, actualEnvelope)

        val decrypted = CryptoEnvelope.decrypt(actualEnvelope, key)
        assertEquals(plaintextUtf8, String(decrypted, StandardCharsets.UTF_8))
    }

    @Test
    fun encryptsSamplePdfAndWritesGateArtifactsOutsideGit() {
        val pdfBytes = javaClass.getResourceAsStream("/sample.pdf")?.use { it.readBytes() }
            ?: error("Missing test resource /sample.pdf")

        val pdfHeader = "%PDF".toByteArray(StandardCharsets.US_ASCII)
        assertTrue("Fixture must start with %PDF", containsSubsequence(pdfBytes, pdfHeader))

        val sha256Hex = CryptoEnvelope.toHex(
            MessageDigest.getInstance("SHA-256").digest(pdfBytes)
        )
        println("SAMPLE_PDF_BYTES=${pdfBytes.size}")
        println("SAMPLE_PDF_SHA256=$sha256Hex")

        val encrypted = CryptoEnvelope.encrypt(pdfBytes)
        assertEquals(
            "Envelope size must equal 12B nonce + plaintext + 16B tag",
            pdfBytes.size + CryptoEnvelope.MIN_ENVELOPE_BYTES,
            encrypted.envelope.size
        )
        assertEquals(CryptoEnvelope.KEY_BYTES, encrypted.key.size)

        // Plaintext PDF header must never appear in ciphertext envelope
        assertFalse(
            "%PDF header bytes must NOT appear in ciphertext",
            containsSubsequence(encrypted.envelope, pdfHeader)
        )

        // Round-trip decrypt verification
        val decrypted = CryptoEnvelope.decrypt(encrypted.envelope, encrypted.key)
        assertArrayEquals(pdfBytes, decrypted)
        val decryptedSha256 = CryptoEnvelope.toHex(
            MessageDigest.getInstance("SHA-256").digest(decrypted)
        )
        assertEquals(sha256Hex, decryptedSha256)

        // Write .zt envelope and hex key to /tmp (outside git repo) for Block 3 Gate
        val tmp = System.getProperty("java.io.tmpdir")
        val ztFile = File(tmp, "zt_m4_sample.zt")
        val keyFile = File(tmp, "zt_m4_sample.key")
        ztFile.writeBytes(encrypted.envelope)
        keyFile.writeText(CryptoEnvelope.toHex(encrypted.key) + "\n", StandardCharsets.US_ASCII)

        println("ZTM4_SAMPLE_ZT_PATH=${ztFile.absolutePath}")
        println("ZTM4_SAMPLE_ZT_BYTES=${ztFile.length()}")
        println("ZTM4_SAMPLE_KEY_PATH=${keyFile.absolutePath}")

        // Wipe key in memory and assert all bytes are zeroed
        encrypted.wipeKey()
        assertTrue(
            "Key array must be overwritten with 0x00 after wipeKey()",
            encrypted.key.all { it == 0.toByte() }
        )
    }

    @Test
    fun encryptAndWipeKeyZerosKeyAfterCallback() {
        val sample = "ZeroTrace ephemeral key wipe check".toByteArray(StandardCharsets.UTF_8)
        var capturedKeyRef: ByteArray? = null
        var keyHexSnapshot = ""

        val envelope = CryptoEnvelope.encryptAndWipeKey(sample) { key, _ ->
            capturedKeyRef = key
            keyHexSnapshot = CryptoEnvelope.toHex(key)
        }

        val keyRef = requireNotNull(capturedKeyRef)
        assertTrue("Key must be wiped to 0x00 after encryptAndWipeKey returns", keyRef.all { it == 0.toByte() })

        val restoredKey = CryptoEnvelope.fromHex(keyHexSnapshot)
        assertArrayEquals(sample, CryptoEnvelope.decrypt(envelope, restoredKey))
    }

    @Test(expected = AEADBadTagException::class)
    fun tamperedCiphertextFailsGcmAuthentication() {
        val encrypted = CryptoEnvelope.encrypt("secret".toByteArray(StandardCharsets.UTF_8))
        val tampered = encrypted.envelope.copyOf()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0xFF).toByte()
        try {
            CryptoEnvelope.decrypt(tampered, encrypted.key)
        } finally {
            encrypted.wipeAll()
        }
    }

    @Test(expected = IllegalArgumentException::class)
    fun shortEnvelopeIsRejected() {
        val key = CryptoEnvelope.generateKey()
        try {
            CryptoEnvelope.decrypt(ByteArray(CryptoEnvelope.MIN_ENVELOPE_BYTES - 1), key)
        } finally {
            CryptoEnvelope.wipe(key)
        }
    }

    private fun containsSubsequence(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || haystack.size < needle.size) return false
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }
}
