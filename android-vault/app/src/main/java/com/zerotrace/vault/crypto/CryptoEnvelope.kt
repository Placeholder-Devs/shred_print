package com.zerotrace.vault.crypto

import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-JVM AES-256-GCM binary envelope engine conforming to ZeroTrace Contract v1.0.0-day1.
 *
 * Binary layout (byte-exact):
 *   NONCE (12 B) || CIPHERTEXT (N B) || GCM_TAG (16 B)
 * Minimum valid envelope size: 28 bytes. Associated Authenticated Data (AAD): empty.
 */
object CryptoEnvelope {

    const val KEY_BYTES = 32
    const val NONCE_BYTES = 12
    const val TAG_BITS = 128
    const val TAG_BYTES = 16
    const val MIN_ENVELOPE_BYTES = NONCE_BYTES + TAG_BYTES // 28 bytes
    private const val TRANSFORMATION = "AES/GCM/NoPadding"

    private val secureRandom = SecureRandom()

    /**
     * Holds the encrypted `.zt` binary envelope alongside the ephemeral 32-byte print-pass key.
     * Callers MUST invoke [wipeKey] as soon as the key has been relayed/persisted out-of-band.
     */
    class EncryptedPass(
        val envelope: ByteArray,
        val key: ByteArray,
        val nonceHex: String
    ) : AutoCloseable {
        fun wipeKey() {
            Arrays.fill(key, 0.toByte())
        }

        fun wipeAll() {
            Arrays.fill(key, 0.toByte())
            Arrays.fill(envelope, 0.toByte())
        }

        override fun close() {
            wipeKey()
        }
    }

    /**
     * Generates a fresh 32-byte AES-256 key using [KeyGenerator] + [SecureRandom]
     * and a fresh 12-byte GCM nonce per print pass.
     */
    fun generateKey(): ByteArray {
        val keyGen = KeyGenerator.getInstance("AES")
        keyGen.init(KEY_BYTES * 8, secureRandom)
        val secretKey = keyGen.generateKey()
        val encoded = secretKey.encoded
        require(encoded.size == KEY_BYTES) {
            "Expected $KEY_BYTES-byte AES key, got ${encoded.size}"
        }
        return encoded
    }

    /**
     * Generates a fresh 12-byte cryptographically random nonce.
     */
    fun generateNonce(): ByteArray {
        val nonce = ByteArray(NONCE_BYTES)
        secureRandom.nextBytes(nonce)
        return nonce
    }

    /**
     * Encrypts [plaintext] using a fresh 32-byte AES-256 key and fresh 12-byte nonce.
     * Intermediate sensitive arrays (nonce copy, ciphertext+tag scratch) are wiped with 0x00.
     */
    fun encrypt(plaintext: ByteArray): EncryptedPass {
        val key = generateKey()
        val nonce = generateNonce()
        val nonceHex = toHex(nonce)
        return try {
            val envelope = encryptWithKeyAndNonce(plaintext, key, nonce)
            EncryptedPass(envelope = envelope, key = key, nonceHex = nonceHex)
        } finally {
            Arrays.fill(nonce, 0.toByte())
        }
    }

    /**
     * Encrypts [plaintext] with a fresh per-pass key, hands the key to [onKeyReady]
     * (e.g. for ephemeral WS key-relay or test fixture output), and immediately wipes
     * both key and nonce in memory via [Arrays.fill].
     */
    fun encryptAndWipeKey(plaintext: ByteArray, onKeyReady: (key: ByteArray, nonceHex: String) -> Unit): ByteArray {
        val key = generateKey()
        val nonce = generateNonce()
        val nonceHex = toHex(nonce)
        return try {
            val envelope = encryptWithKeyAndNonce(plaintext, key, nonce)
            onKeyReady(key, nonceHex)
            envelope
        } finally {
            Arrays.fill(key, 0.toByte())
            Arrays.fill(nonce, 0.toByte())
        }
    }

    /**
     * Encrypts [plaintext] deterministically using explicit [key] (32 bytes) and [nonce] (12 bytes).
     * Prepends the 12-byte nonce to `Cipher.doFinal(plaintext)` (which produces `ct || 16B tag`).
     * Overwrites intermediate scratch arrays after assembling the envelope.
     */
    fun encryptWithKeyAndNonce(plaintext: ByteArray, key: ByteArray, nonce: ByteArray): ByteArray {
        require(key.size == KEY_BYTES) { "Key must be $KEY_BYTES bytes, got ${key.size}" }
        require(nonce.size == NONCE_BYTES) { "Nonce must be $NONCE_BYTES bytes, got ${nonce.size}" }

        val keyCopy = key.copyOf()
        val nonceCopy = nonce.copyOf()
        var ctAndTag: ByteArray? = null
        try {
            val keySpec = SecretKeySpec(keyCopy, "AES")
            val gcmSpec = GCMParameterSpec(TAG_BITS, nonceCopy)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec)
            // Empty AAD per frozen Day-1 contract
            val result = cipher.doFinal(plaintext)
            ctAndTag = result

            val envelope = ByteArray(NONCE_BYTES + result.size)
            System.arraycopy(nonceCopy, 0, envelope, 0, NONCE_BYTES)
            System.arraycopy(result, 0, envelope, NONCE_BYTES, result.size)
            return envelope
        } finally {
            Arrays.fill(keyCopy, 0.toByte())
            Arrays.fill(nonceCopy, 0.toByte())
            ctAndTag?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    /**
     * Decrypts a ZeroTrace binary [envelope] (`12B nonce || ct || 16B tag`) using [key].
     */
    fun decrypt(envelope: ByteArray, key: ByteArray): ByteArray {
        require(key.size == KEY_BYTES) { "Key must be $KEY_BYTES bytes, got ${key.size}" }
        require(envelope.size >= MIN_ENVELOPE_BYTES) {
            "Envelope must be at least $MIN_ENVELOPE_BYTES bytes, got ${envelope.size}"
        }

        val keyCopy = key.copyOf()
        val nonce = envelope.copyOfRange(0, NONCE_BYTES)
        val ctAndTag = envelope.copyOfRange(NONCE_BYTES, envelope.size)
        return try {
            val keySpec = SecretKeySpec(keyCopy, "AES")
            val gcmSpec = GCMParameterSpec(TAG_BITS, nonce)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec)
            cipher.doFinal(ctAndTag)
        } finally {
            Arrays.fill(keyCopy, 0.toByte())
            Arrays.fill(nonce, 0.toByte())
            Arrays.fill(ctAndTag, 0.toByte())
        }
    }

    fun wipe(vararg buffers: ByteArray?) {
        for (buf in buffers) {
            if (buf != null) {
                Arrays.fill(buf, 0.toByte())
            }
        }
    }

    fun toHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(HEX_CHARS[v ushr 4])
            sb.append(HEX_CHARS[v and 0x0F])
        }
        return sb.toString()
    }

    fun fromHex(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Hex string must have even length" }
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(clean[i * 2], 16)
            val lo = Character.digit(clean[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0) { "Invalid hex character at index ${i * 2}" }
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    private val HEX_CHARS = "0123456789abcdef".toCharArray()
}
