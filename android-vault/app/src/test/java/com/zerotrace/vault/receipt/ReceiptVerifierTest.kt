package com.zerotrace.vault.receipt

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class ReceiptVerifierTest {

    @Test
    fun canonicalizeSortsKeysRemovesSignatureLeavesSlashesUnescaped() {
        val raw = javaClass.getResourceAsStream("/fake_receipt.json")
            ?.bufferedReader(StandardCharsets.UTF_8)
            ?.use { it.readText() }
            ?: error("Missing /fake_receipt.json")

        val canonical = ReceiptVerifier.canonicalizeWithoutSignature(raw)

        // No whitespace outside string values, no signature_b64, slashes unescaped
        assertFalse(canonical.contains("signature_b64"))
        assertTrue(canonical.contains("arn:aws:kms:ap-south-1:000000000000:key/test"))
        assertFalse(canonical.contains("\\/"))
        assertFalse(canonical.contains(": "))
        assertFalse(canonical.contains(", "))

        val expected =
            """{"cloud_proven":{"cedar_revoked":true,"deleted_at":1797500123,"objects_deleted":1,"s3_deleted":true,"shred_reason":"PRINTED"},"edge_attested":{"attested_at":1797500120,"buffer_pinned":false,"key_pinned":true,"kiosk_id":"kiosk-test","kiosk_wipe_reported":true,"wiped_bytes":1024},"kms_key_id":"arn:aws:kms:ap-south-1:000000000000:key/test","receipt_version":"1","session_id":"test-session-1","signing_algorithm":"ECDSA_SHA_256"}"""
        assertEquals(expected, canonical)
    }

    @Test
    fun verifySignatureValidAndInvalidOnFlippedByte() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val keyPair = kpg.generateKeyPair()
        val spkiB64 = Base64.getEncoder().encodeToString(keyPair.public.encoded)

        val unsignedJson =
            """{"receipt_version":"1","session_id":"sess-ec","cloud_proven":{"s3_deleted":true,"cedar_revoked":true,"deleted_at":1797500123,"shred_reason":"PRINTED","objects_deleted":1},"edge_attested":null,"kms_key_id":"arn:aws:kms:ap-south-1:000000000000:key/test","signing_algorithm":"ECDSA_SHA_256"}"""
        val canonical = ReceiptVerifier.canonicalizeWithoutSignature(unsignedJson)
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(canonical.toByteArray(StandardCharsets.UTF_8))
        val sigBytes = signer.sign()
        val sigB64 = Base64.getEncoder().encodeToString(sigBytes)

        val signedReceipt = unsignedJson.dropLast(1) + ""","signature_b64":"$sigB64"}"""
        val validResult = ReceiptVerifier.verifyReceiptSignature(signedReceipt, spkiB64)
        assertEquals(ReceiptVerifier.SignatureStatus.VALID, validResult.status)

        // Flip one byte in the signature -> INVALID
        val tamperedSig = sigBytes.copyOf()
        tamperedSig[tamperedSig.size - 1] = (tamperedSig[tamperedSig.size - 1].toInt() xor 0x01).toByte()
        val tamperedSigB64 = Base64.getEncoder().encodeToString(tamperedSig)
        val tamperedReceipt = unsignedJson.dropLast(1) + ""","signature_b64":"$tamperedSigB64"}"""
        val invalidResult = ReceiptVerifier.verifyReceiptSignature(tamperedReceipt, spkiB64)
        assertEquals(ReceiptVerifier.SignatureStatus.INVALID, invalidResult.status)

        // Missing public key -> UNCHECKED
        val uncheckedResult = ReceiptVerifier.verifyReceiptSignature(signedReceipt, null)
        assertEquals(ReceiptVerifier.SignatureStatus.UNCHECKED, uncheckedResult.status)
    }

    @Test
    fun fakeReceiptShowsSignatureInvalid() {
        val result = ReceiptVerifier.verifyReceiptSignature(
            DebugFakeReceiptData.FAKE_RECEIPT_JSON,
            DebugFakeReceiptData.FAKE_PUBLIC_KEY_SPKI_B64
        )
        assertEquals(ReceiptVerifier.SignatureStatus.INVALID, result.status)
    }

    @Test
    fun parsesNullEdgeAttestedAndFormatsFields() {
        val json =
            """{"receipt_version":"1","session_id":"s-null","cloud_proven":{"s3_deleted":true,"cedar_revoked":false,"deleted_at":1797500123,"shred_reason":"DENIED","objects_deleted":1},"edge_attested":null,"kms_key_id":"arn:aws:kms:ap-south-1:000000000000:key/test","signing_algorithm":"ECDSA_SHA_256","signature_b64":"AAAA"}"""
        val receipt = ReceiptParser.parse(json)
        assertNull(receipt.edgeAttested)
        assertEquals("Yes", ReceiptFormatter.formatBoolean(receipt.cloudProven.s3Deleted))
        assertEquals("No", ReceiptFormatter.formatBoolean(receipt.cloudProven.cedarRevoked))
        assertEquals("Printed, then shredded", ReceiptFormatter.formatShredReason("PRINTED"))
        assertEquals("You denied it, shredded", ReceiptFormatter.formatShredReason("DENIED"))
        assertEquals("Expired unused, shredded", ReceiptFormatter.formatShredReason("TIMEOUT"))
    }
}
