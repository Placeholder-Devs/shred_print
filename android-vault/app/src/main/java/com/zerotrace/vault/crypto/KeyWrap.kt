package com.zerotrace.vault.crypto

import org.bouncycastle.math.ec.rfc7748.X25519
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Arrays
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * KWRAP-v1: wraps the one-time document key `K_doc` to the kiosk's ephemeral X25519
 * public key `pk_kiosk`, so AWS only ever relays an opaque envelope.
 *
 * ```
 * shared  = X25519(sender_esk, pk_kiosk)            (all-zero output rejected)
 * salt    = sender_epk || pk_kiosk                   (64 bytes)
 * K_wrap  = HKDF-SHA256(ikm = shared, salt, info = "flashpaper/kwrap/v1", L = 32)
 * ct||tag = AES-256-GCM(K_wrap, nonce(12), K_doc, aad = session_id UTF-8)
 * blob    = 0x01 || sender_epk(32) || nonce(12) || ct(32) || tag(16)    = 93 bytes
 * ```
 *
 * X25519 uses BouncyCastle's RFC 7748 implementation because platform XDH support
 * is not available on minSdk 26. Reference vector: `docs/kwrap_test_vector.json`.
 */
object KeyWrap {

    const val VERSION: Byte = 0x01
    const val KEY_BYTES = 32
    const val NONCE_BYTES = 12
    const val TAG_BITS = 128
    const val BLOB_BYTES = 1 + KEY_BYTES + NONCE_BYTES + KEY_BYTES + 16 // 93
    val INFO: ByteArray = "flashpaper/kwrap/v1".toByteArray(StandardCharsets.US_ASCII)
    val SAS_DOMAIN: ByteArray = "shredprint/sas/v1|".toByteArray(StandardCharsets.UTF_8)
    const val SAS_ALPHABET: String = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    private val secureRandom = SecureRandom()

    class KeyWrapException(message: String) : Exception(message)

    /** Wraps [kDoc] to [pkKiosk] with a fresh random sender key and nonce. */
    fun wrap(pkKiosk: ByteArray, kDoc: ByteArray, sessionId: String): ByteArray {
        val senderEsk = ByteArray(KEY_BYTES)
        X25519.generatePrivateKey(secureRandom, senderEsk)
        val nonce = ByteArray(NONCE_BYTES).also { secureRandom.nextBytes(it) }
        return try {
            wrapWith(pkKiosk, kDoc, sessionId, senderEsk, nonce)
        } finally {
            Arrays.fill(senderEsk, 0)
        }
    }

    /** [wrap] encoded as standard padded base64 (`wrapped_key_b64` on the wire). */
    fun wrapToBase64(pkKioskB64: String, kDoc: ByteArray, sessionId: String): String {
        val pk = decodePublicKeyB64(pkKioskB64)
        val blob = wrap(pk, kDoc, sessionId)
        return Base64.getEncoder().encodeToString(blob)
    }

    /** Decodes and validates a base64 `pk_kiosk_b64` (32 raw bytes). */
    fun decodePublicKeyB64(pkKioskB64: String): ByteArray {
        val pk = try {
            Base64.getDecoder().decode(pkKioskB64.trim())
        } catch (e: IllegalArgumentException) {
            throw KeyWrapException("pk_kiosk_b64 is not valid base64")
        }
        if (pk.size != KEY_BYTES) throw KeyWrapException("pk_kiosk must be $KEY_BYTES bytes, got ${pk.size}")
        return pk
    }

    /**
     * Derives the 6-character visual Short Authentication String (SAS) formatted as `XXX-XXX`
     * from `session_id` and the kiosk's raw 32-byte X25519 public key `pk_kiosk`:
     *
     * ```
     * digest = SHA-256("shredprint/sas/v1|" || session_id || "|" || pk_kiosk)
     * ```
     *
     * First 30 bits MSB-first mapped to Crockford Base32 (excludes I, L, O, U).
     */
    fun deriveSas(sessionId: String, pkKiosk: ByteArray): String {
        require(pkKiosk.size == KEY_BYTES) { "pk_kiosk must be $KEY_BYTES bytes, got ${pkKiosk.size}" }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(SAS_DOMAIN)
        md.update(sessionId.toByteArray(StandardCharsets.UTF_8))
        md.update("|".toByteArray(StandardCharsets.UTF_8))
        md.update(pkKiosk)
        val digest = md.digest()

        val v = ((digest[0].toInt() and 0xFF) shl 24) or
            ((digest[1].toInt() and 0xFF) shl 16) or
            ((digest[2].toInt() and 0xFF) shl 8) or
            (digest[3].toInt() and 0xFF)

        val chars = CharArray(6)
        chars[0] = SAS_ALPHABET[(v ushr 27) and 0x1F]
        chars[1] = SAS_ALPHABET[(v ushr 22) and 0x1F]
        chars[2] = SAS_ALPHABET[(v ushr 17) and 0x1F]
        chars[3] = SAS_ALPHABET[(v ushr 12) and 0x1F]
        chars[4] = SAS_ALPHABET[(v ushr 7) and 0x1F]
        chars[5] = SAS_ALPHABET[(v ushr 2) and 0x1F]
        return "${chars[0]}${chars[1]}${chars[2]}-${chars[3]}${chars[4]}${chars[5]}"
    }

    /** Convenience overload of [deriveSas] accepting standard padded base64 `pk_kiosk_b64`. */
    fun deriveSasFromBase64(sessionId: String, pkKioskB64: String): String {
        return deriveSas(sessionId, decodePublicKeyB64(pkKioskB64))
    }

    /**
     * Deterministic wrap with explicit [senderEsk] and [nonce]. Only for reference
     * vector tests; production callers must use [wrap].
     */
    internal fun wrapWith(
        pkKiosk: ByteArray,
        kDoc: ByteArray,
        sessionId: String,
        senderEsk: ByteArray,
        nonce: ByteArray
    ): ByteArray {
        require(pkKiosk.size == KEY_BYTES) { "pk_kiosk must be $KEY_BYTES bytes" }
        require(kDoc.size == KEY_BYTES) { "K_doc must be $KEY_BYTES bytes" }
        require(senderEsk.size == KEY_BYTES) { "sender key must be $KEY_BYTES bytes" }
        require(nonce.size == NONCE_BYTES) { "nonce must be $NONCE_BYTES bytes" }

        val senderEpk = ByteArray(KEY_BYTES)
        X25519.generatePublicKey(senderEsk, 0, senderEpk, 0)

        val shared = ByteArray(KEY_BYTES)
        var kWrap: ByteArray? = null
        try {
            if (!X25519.calculateAgreement(senderEsk, 0, pkKiosk, 0, shared, 0)) {
                throw KeyWrapException("X25519 shared secret is all-zero (low-order pk_kiosk rejected)")
            }
            kWrap = hkdfSha256(shared, salt = senderEpk + pkKiosk, info = INFO)
            val ctAndTag = aesGcm(Cipher.ENCRYPT_MODE, kWrap, nonce, sessionId, kDoc)

            val blob = ByteArray(BLOB_BYTES)
            blob[0] = VERSION
            System.arraycopy(senderEpk, 0, blob, 1, KEY_BYTES)
            System.arraycopy(nonce, 0, blob, 1 + KEY_BYTES, NONCE_BYTES)
            System.arraycopy(ctAndTag, 0, blob, 1 + KEY_BYTES + NONCE_BYTES, ctAndTag.size)
            return blob
        } finally {
            Arrays.fill(shared, 0)
            kWrap?.let { Arrays.fill(it, 0) }
        }
    }

    /**
     * Kiosk-side unwrap. The real kiosk is the Rust binary; this exists so JVM tests
     * can prove the round trip.
     */
    internal fun unwrap(kioskSk: ByteArray, blob: ByteArray, sessionId: String): ByteArray {
        if (blob.size != BLOB_BYTES) throw KeyWrapException("blob must be $BLOB_BYTES bytes")
        if (blob[0] != VERSION) throw KeyWrapException("unsupported version ${blob[0]}")
        val senderEpk = blob.copyOfRange(1, 1 + KEY_BYTES)
        val nonce = blob.copyOfRange(1 + KEY_BYTES, 1 + KEY_BYTES + NONCE_BYTES)
        val ctAndTag = blob.copyOfRange(1 + KEY_BYTES + NONCE_BYTES, BLOB_BYTES)

        val pkKiosk = ByteArray(KEY_BYTES)
        X25519.generatePublicKey(kioskSk, 0, pkKiosk, 0)
        val shared = ByteArray(KEY_BYTES)
        var kWrap: ByteArray? = null
        try {
            if (!X25519.calculateAgreement(kioskSk, 0, senderEpk, 0, shared, 0)) {
                throw KeyWrapException("low-order sender key")
            }
            kWrap = hkdfSha256(shared, salt = senderEpk + pkKiosk, info = INFO)
            return aesGcm(Cipher.DECRYPT_MODE, kWrap, nonce, sessionId, ctAndTag)
        } finally {
            Arrays.fill(shared, 0)
            kWrap?.let { Arrays.fill(it, 0) }
        }
    }

    /** RFC 5869 HKDF-SHA256 with a single 32-byte output block. */
    internal fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray): ByteArray {
        val prk = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(salt, "HmacSHA256"))
            doFinal(ikm)
        }
        try {
            return Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(prk, "HmacSHA256"))
                update(info)
                update(0x01.toByte())
                doFinal()
            }
        } finally {
            Arrays.fill(prk, 0)
        }
    }

    private fun aesGcm(mode: Int, key: ByteArray, nonce: ByteArray, sessionId: String, input: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(sessionId.toByteArray(StandardCharsets.UTF_8))
        return cipher.doFinal(input)
    }
}
