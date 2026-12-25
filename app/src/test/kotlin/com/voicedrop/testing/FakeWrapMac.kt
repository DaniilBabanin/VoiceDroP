package com.voicedrop.testing

import com.voicedrop.crypto.WrapHmacMismatch
import com.voicedrop.crypto.WrapMac
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * JVM stand-in for the Keystore-backed [WrapMac]: AES-GCM `[iv:12 || ct || tag:16]`
 * plus HMAC-SHA256 over `column || 0x00 || rowId || 0x00 || wrapped`. Each instance
 * has its own keys, like each phone does.
 */
class FakeWrapMac : WrapMac {
    private val random = SecureRandom()
    private val wrapKey: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val macKey = SecretKeySpec(ByteArray(32).also(random::nextBytes), "HmacSHA256")

    override fun wrapAndMac(columnName: String, rowId: ByteArray, plain: ByteArray): Pair<ByteArray, ByteArray> {
        val iv = ByteArray(IV_BYTES).also(random::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, wrapKey, GCMParameterSpec(128, iv))
        val wrapped = iv + cipher.doFinal(plain)
        return wrapped to bindingHmac(columnName, rowId, wrapped)
    }

    override fun unwrapAndVerify(columnName: String, rowId: ByteArray, wrapped: ByteArray, hmac: ByteArray): ByteArray {
        if (!MessageDigest.isEqual(bindingHmac(columnName, rowId, wrapped), hmac)) throw WrapHmacMismatch()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, wrapKey, GCMParameterSpec(128, wrapped, 0, IV_BYTES))
        return cipher.doFinal(wrapped, IV_BYTES, wrapped.size - IV_BYTES)
    }

    private fun bindingHmac(column: String, rowId: ByteArray, wrapped: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(macKey)
            update(column.toByteArray(Charsets.UTF_8))
            update(0x00.toByte())
            update(rowId)
            update(0x00.toByte())
            update(wrapped)
            doFinal()
        }

    private companion object {
        const val IV_BYTES = 12
    }
}
