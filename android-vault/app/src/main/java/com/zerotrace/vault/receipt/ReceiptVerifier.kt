package com.zerotrace.vault.receipt

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import java.math.BigDecimal
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * Canonical JSON serializer and ECDSA-SHA256 verifier for Shred Print destruction receipts.
 *
 * Does not rely on any JSON library's key ordering or escaping.
 */
object ReceiptVerifier {

    enum class SignatureStatus {
        VALID,
        INVALID,
        UNCHECKED
    }

    data class VerificationResult(
        val status: SignatureStatus,
        val canonicalJson: String? = null
    )

    /**
     * Builds the canonical JSON string for [rawReceiptJson] with `signature_b64` removed:
     * - keys sorted A to Z by Unicode code point at every nesting level
     * - no whitespace outside strings
     * - integers rendered as plain integers (no `.0`, no exponent)
     * - `/` left unescaped
     */
    fun canonicalizeWithoutSignature(rawReceiptJson: String): String {
        val root = JsonParser.parseString(rawReceiptJson).asJsonObject
        val filtered = JsonObject()
        for ((k, v) in root.entrySet()) {
            if (k != "signature_b64") {
                filtered.add(k, v)
            }
        }
        val sb = StringBuilder()
        writeCanonicalElement(filtered, sb)
        return sb.toString()
    }

    fun verifyReceiptSignature(
        rawReceiptJson: String,
        publicKeySpkiB64: String?
    ): VerificationResult {
        if (publicKeySpkiB64.isNullOrBlank()) {
            return VerificationResult(SignatureStatus.UNCHECKED)
        }
        val canonicalJson = try {
            canonicalizeWithoutSignature(rawReceiptJson)
        } catch (_: Exception) {
            return VerificationResult(SignatureStatus.INVALID)
        }

        val signatureB64 = try {
            val root = JsonParser.parseString(rawReceiptJson).asJsonObject
            root.get("signature_b64")?.takeIf { !it.isJsonNull }?.asString.orEmpty()
        } catch (_: Exception) {
            return VerificationResult(SignatureStatus.INVALID, canonicalJson)
        }
        if (signatureB64.isBlank()) {
            return VerificationResult(SignatureStatus.INVALID, canonicalJson)
        }

        return try {
            val spkiBytes = Base64.getDecoder().decode(publicKeySpkiB64.trim())
            val publicKey = KeyFactory.getInstance("EC")
                .generatePublic(X509EncodedKeySpec(spkiBytes))
            val sigBytes = Base64.getDecoder().decode(signatureB64.trim())
            val signer = Signature.getInstance("SHA256withECDSA")
            signer.initVerify(publicKey)
            signer.update(canonicalJson.toByteArray(StandardCharsets.UTF_8))
            val ok = signer.verify(sigBytes)
            VerificationResult(
                status = if (ok) SignatureStatus.VALID else SignatureStatus.INVALID,
                canonicalJson = canonicalJson
            )
        } catch (_: Exception) {
            VerificationResult(SignatureStatus.INVALID, canonicalJson)
        }
    }

    private fun writeCanonicalElement(element: JsonElement, out: StringBuilder) {
        when {
            element.isJsonNull -> out.append("null")
            element.isJsonObject -> writeCanonicalObject(element.asJsonObject, out)
            element.isJsonArray -> writeCanonicalArray(element.asJsonArray, out)
            element.isJsonPrimitive -> writeCanonicalPrimitive(element.asJsonPrimitive, out)
        }
    }

    private fun writeCanonicalObject(obj: JsonObject, out: StringBuilder) {
        out.append('{')
        val sortedEntries = obj.entrySet().sortedWith { a, b ->
            compareCodePoints(a.key, b.key)
        }
        sortedEntries.forEachIndexed { index, (key, value) ->
            if (index > 0) out.append(',')
            out.append(escapeJsonString(key))
            out.append(':')
            writeCanonicalElement(value, out)
        }
        out.append('}')
    }

    private fun writeCanonicalArray(arr: JsonArray, out: StringBuilder) {
        out.append('[')
        for (i in 0 until arr.size()) {
            if (i > 0) out.append(',')
            writeCanonicalElement(arr[i], out)
        }
        out.append(']')
    }

    private fun writeCanonicalPrimitive(prim: JsonPrimitive, out: StringBuilder) {
        when {
            prim.isBoolean -> out.append(if (prim.asBoolean) "true" else "false")
            prim.isNumber -> out.append(formatNumber(prim.asBigDecimal))
            prim.isString -> out.append(escapeJsonString(prim.asString))
        }
    }

    private fun formatNumber(bd: BigDecimal): String {
        val stripped = bd.stripTrailingZeros()
        return if (stripped.scale() <= 0) {
            stripped.toBigInteger().toString()
        } else {
            stripped.toPlainString()
        }
    }

    /**
     * Single string-escaping function for canonical JSON:
     * escapes `"`, `\`, and control characters (< 0x20) only.
     * Does NOT escape `/`.
     */
    internal fun escapeJsonString(value: String): String {
        val sb = StringBuilder(value.length + 2)
        sb.append('"')
        for (i in value.indices) {
            val ch = value[i]
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append(String.format("\\u%04x", ch.code))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        sb.append('"')
        return sb.toString()
    }

    private fun compareCodePoints(a: String, b: String): Int {
        var i = 0
        var j = 0
        while (i < a.length && j < b.length) {
            val cpA = a.codePointAt(i)
            val cpB = b.codePointAt(j)
            if (cpA != cpB) return cpA.compareTo(cpB)
            i += Character.charCount(cpA)
            j += Character.charCount(cpB)
        }
        return a.length.compareTo(b.length)
    }
}
