package io.github.heidaridev.kite

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import io.github.heidaridev.kite.ffi.generateKey
import java.io.File
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The relay's private key and the paired computers' public keys, in files only this app can read
 * and that backups skip. The private key is stored encrypted with an AES key that stays inside
 * Android Keystore.
 *
 * Some phones lose that AES key, after a system update for one. What it encrypted is gone then, so the
 * phone starts as a new one: a new key and no computers. They have to be paired again.
 */
internal object Store {

    private const val KEYSTORE = "AndroidKeyStore"
    private const val ALIAS = "relay-key-wrap"
    private const val PROBE = "probe"
    private const val IV = 12
    private const val KEY = 32
    private const val TAG = 16

    fun privateKey(context: Context): ByteArray {
        val file = AtomicFile(File(context.noBackupFilesDir, "relay.key"))
        if (file.baseFile.exists()) {
            decrypt(file.readFully())?.let { return it }
            // The computers trust the lost key, not the new one.
            AtomicFile(File(context.noBackupFilesDir, "peers")).delete()
            KeyStore.getInstance(KEYSTORE).apply { load(null) }.deleteEntry(ALIAS)
        }
        val key = generateKey()
        write(file, encrypt(key))
        return key
    }

    fun peers(context: Context): List<ByteArray> {
        val file = AtomicFile(File(context.noBackupFilesDir, "peers"))
        if (!file.baseFile.exists()) return emptyList()
        // A file of the wrong size is not ours to guess at; start without paired computers.
        val data = file.readFully().takeIf { it.size % KEY == 0 } ?: return emptyList()
        return (data.indices step KEY).map { data.copyOfRange(it, it + KEY) }
    }

    fun savePeers(context: Context, peers: List<ByteArray>) {
        write(AtomicFile(File(context.noBackupFilesDir, "peers")), peers.fold(ByteArray(0)) { all, k -> all + k })
    }

    /** What the paired computers call themselves, by their keys. Only for the lists on the screen. */
    fun names(context: Context): Map<String, String> = prefs(context).all.mapNotNull { (key, name) ->
        (name as? String)?.let { key to it }
    }.toMap()

    /** Replaces them all, so that a computer that was removed leaves no name behind. */
    fun saveNames(context: Context, names: Map<String, String>) {
        prefs(context).edit().clear().apply { names.forEach { (key, name) -> putString(key, name) } }.apply()
    }

    private fun prefs(context: Context) = context.getSharedPreferences("computers", Context.MODE_PRIVATE)

    private fun write(file: AtomicFile, data: ByteArray) {
        val out = file.startWrite()
        try {
            out.write(data)
            file.finishWrite(out)
        } catch (e: Exception) {
            file.failWrite(out)
            throw e
        }
    }

    private fun encrypt(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, storedKey() ?: newKey(ALIAS))
        return cipher.iv + cipher.doFinal(plain)
    }

    /** Null when it can never be read again. Any other failure is thrown: the next start may be luckier. */
    private fun decrypt(data: ByteArray): ByteArray? {
        if (data.size != IV + KEY + TAG) return null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, storedKey() ?: return null, GCMParameterSpec(8 * TAG, data, 0, IV))
            cipher.doFinal(data, IV, data.size - IV)
        } catch (e: BadPaddingException) {
            null // encrypted with another key, or damaged
        } catch (e: UnrecoverableKeyException) {
            null
        } catch (e: InvalidKeyException) {
            if (e is KeyPermanentlyInvalidatedException) null else throw e
        }
    }

    private fun storedKey(): SecretKey? {
        val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        return try {
            keyStore.getKey(ALIAS, null) as? SecretKey
        } catch (e: UnrecoverableKeyException) {
            // Android says this of a lost key, but also while the keystore starts again. Making another key
            // fails then, with an error of its own; once that works, the second answer is the true one.
            newKey(PROBE)
            keyStore.deleteEntry(PROBE)
            keyStore.getKey(ALIAS, null) as? SecretKey
        }
    }

    private fun newKey(alias: String): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }
}
