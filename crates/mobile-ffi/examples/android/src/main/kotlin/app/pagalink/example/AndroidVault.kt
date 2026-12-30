package app.pagalink.example

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import app.pagalink.core.KeyRead
import app.pagalink.core.SecureVault
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

// Rust seals individual credentials. AndroidKeyStore wraps the master key.
internal class AndroidVault(context: Context) : SecureVault {
    private val prefs = context.getSharedPreferences("pagalink.keys", Context.MODE_PRIVATE)
    private val alias = "app.pagalink.wrapping.v1"

    private fun wrappingKey(create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (store.containsAlias(alias)) return store.getKey(alias, null) as SecretKey
        check(create && prefs.all.isEmpty())
        val generator = KeyGenerator.getInstance("AES", "AndroidKeyStore")
        generator.init(KeyGenParameterSpec.Builder(
            alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).build())
        return generator.generateKey()
    }

    @Synchronized
    override fun readKey(key: String): KeyRead = runCatching {
        val text = prefs.getString(key, null) ?: return KeyRead.Missing
        val blob = Base64.decode(text, Base64.NO_WRAP)
        require(blob.size > 28)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, wrappingKey(false), GCMParameterSpec(128, blob, 0, 12))
        cipher.updateAAD(key.toByteArray())
        KeyRead.Found(cipher.doFinal(blob, 12, blob.size - 12))
    }.getOrDefault(KeyRead.Unavailable)

    @Synchronized
    override fun writeKey(key: String, value: ByteArray): Boolean = try {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, wrappingKey(true))
        require(cipher.iv.size == 12)
        cipher.updateAAD(key.toByteArray())
        val text = Base64.encodeToString(cipher.iv + cipher.doFinal(value), Base64.NO_WRAP)
        // Rust calls this off the UI thread. Return the durable write result
        // before it commits any ciphertext that depends on the master key.
        val saved = prefs.edit().putString(key, text).commit()
        saved
    } catch (_: Exception) {
        false
    } finally {
        value.fill(0)
    }

    @Synchronized
    override fun deleteKey(key: String): Boolean =
        runCatching { prefs.edit().remove(key).commit() }.getOrDefault(false)
}
