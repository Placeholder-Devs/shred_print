package com.zerotrace.vault.receipt

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

data class CloudProven(
    val s3Deleted: Boolean,
    val cedarRevoked: Boolean,
    val deletedAt: Long,
    val shredReason: String,
    val objectsDeleted: Int
)

data class EdgeAttested(
    val kioskId: String,
    val kioskWipeReported: Boolean,
    val keyPinned: Boolean,
    val bufferPinned: Boolean,
    val wipedBytes: Long,
    val attestedAt: Long
)

data class ReceiptPublicKey(
    val kmsKeyId: String,
    val signingAlgorithm: String,
    val publicKeySpkiB64: String
)

data class DestructionReceipt(
    val receiptVersion: String,
    val sessionId: String,
    val cloudProven: CloudProven,
    val edgeAttested: EdgeAttested?,
    val kmsKeyId: String,
    val signingAlgorithm: String,
    val signatureB64: String,
    val rawJson: String
)

object ReceiptParser {
    fun parse(rawJson: String): DestructionReceipt {
        val root = JsonParser.parseString(rawJson).asJsonObject
        val cp = root.getAsJsonObject("cloud_proven")
            ?: throw IllegalArgumentException("Missing cloud_proven")
        val cloudProven = CloudProven(
            s3Deleted = cp.get("s3_deleted").asBoolean,
            cedarRevoked = cp.get("cedar_revoked").asBoolean,
            deletedAt = cp.get("deleted_at").asLong,
            shredReason = cp.get("shred_reason").asString,
            objectsDeleted = cp.get("objects_deleted").asInt
        )

        val edgeElement = root.get("edge_attested")
        val edgeAttested = if (edgeElement == null || edgeElement.isJsonNull) {
            null
        } else {
            val ea: JsonObject = edgeElement.asJsonObject
            EdgeAttested(
                kioskId = ea.get("kiosk_id").asString,
                kioskWipeReported = ea.get("kiosk_wipe_reported").asBoolean,
                keyPinned = ea.get("key_pinned").asBoolean,
                bufferPinned = ea.get("buffer_pinned").asBoolean,
                wipedBytes = ea.get("wiped_bytes").asLong,
                attestedAt = ea.get("attested_at").asLong
            )
        }

        return DestructionReceipt(
            receiptVersion = root.get("receipt_version").asString,
            sessionId = root.get("session_id").asString,
            cloudProven = cloudProven,
            edgeAttested = edgeAttested,
            kmsKeyId = root.get("kms_key_id").asString,
            signingAlgorithm = root.get("signing_algorithm").asString,
            signatureB64 = root.get("signature_b64")?.takeIf { !it.isJsonNull }?.asString.orEmpty(),
            rawJson = rawJson
        )
    }
}

object ReceiptFormatter {
    private val LOCAL_TIME_FORMATTER: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z", Locale.US)

    fun formatBoolean(value: Boolean): String = if (value) "Yes" else "No"

    fun formatShredReason(reason: String): String {
        return when (reason.trim().uppercase(Locale.US)) {
            "PRINTED" -> "Printed, then shredded"
            "DENIED" -> "You denied it, shredded"
            "TIMEOUT" -> "Expired unused, shredded"
            else -> reason
        }
    }

    fun formatEpochSecondsLocal(
        epochSeconds: Long,
        zoneId: ZoneId = ZoneId.systemDefault()
    ): String {
        return LOCAL_TIME_FORMATTER.withZone(zoneId).format(Instant.ofEpochSecond(epochSeconds))
    }
}

/**
 * Debug-only fake receipt and public key for offline UI testing.
 * Never used in release builds.
 */
object DebugFakeReceiptData {
    const val FAKE_RECEIPT_JSON: String =
        """{"receipt_version":"1","session_id":"test-session-1","cloud_proven":{"s3_deleted":true,"cedar_revoked":true,"deleted_at":1797500123,"shred_reason":"PRINTED","objects_deleted":1},"edge_attested":{"kiosk_id":"kiosk-test","kiosk_wipe_reported":true,"key_pinned":true,"buffer_pinned":false,"wiped_bytes":1024,"attested_at":1797500120},"kms_key_id":"arn:aws:kms:ap-south-1:000000000000:key/test","signing_algorithm":"ECDSA_SHA_256","signature_b64":"AAAA"}"""

    // Valid P-256 SubjectPublicKeyInfo (SPKI) base64 so EC KeyFactory parses it;
    // paired with FAKE_RECEIPT_JSON's bogus "AAAA" signature, verification yields INVALID.
    const val FAKE_PUBLIC_KEY_SPKI_B64: String =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4n7V3o3s6r1kZ+9vN2nH0oM3Q2p7X4s9X2vH6q7L8z1A9r1lJ4y2e5P6uN8J6l9E2n0Y3w5mK8k7l4T1Q3q9Xg=="
}
