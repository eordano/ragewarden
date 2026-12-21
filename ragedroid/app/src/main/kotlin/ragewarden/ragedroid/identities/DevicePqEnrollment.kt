package ragewarden.ragedroid.identities

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import ragewarden.ragedroid.data.StoredRecipient
import ragewarden.ragedroid.jni.RageNative
import ragewarden.ragedroid.model.RecipientKind

private const val TAG = "DevicePqEnrollment"

data class KeystoreBacking(val strongBox: Boolean, val biometric: Boolean) {
    fun describe(): String = when {
        strongBox && biometric -> "StrongBox + biometric"
        strongBox -> "StrongBox (no lock)"
        biometric -> "TEE + biometric"
        else -> "TEE (no lock)"
    }
}

class DevicePqEnrollmentException(
    message: String,
    cause: Throwable? = null,
    val attempts: List<Pair<KeystoreBacking, Throwable>> = emptyList(),
) : RuntimeException(message, cause)

/**
 * Enrols this Android device's post-quantum (`mlkem1024x25519-sha512`) key:
 * 1. Generates an `AndroidKeyStore` AES-256-GCM key (`validity = 0` when
 *    biometric/device-credential lock is enrolled and [activity] is provided).
 * 2. Generates a fresh 32-byte PQ seed + `age1mlkem1024x255191...` public key
 *    via `RageNative.generatePqDeviceKeypair()`.
 * 3. Seals the 32-byte seed with AES-256-GCM (prompting `BiometricPrompt` once
 *    when `validity = 0`), then immediately wipes `seed` and raw JSON bytes.
 * 4. Returns a [StoredRecipient] of kind [RecipientKind.DevicePq] carrying ONLY
 *    the public key for cross-device publishing + local Keystore alias & sealed
 *    seed ciphertext.
 */
suspend fun enrollDevicePqIdentity(
    displayName: String,
    activity: FragmentActivity? = null,
    alias: String = "ragewarden-pq-${UUID.randomUUID()}",
    useStrongBox: Boolean = true,
    requireBiometric: Boolean = true,
): Pair<StoredRecipient, DevicePqIdentity> = withContext(Dispatchers.IO) {
    val canPromptBiometric = requireBiometric && activity != null && isBiometricEnrollable(activity)
    val plan = buildList {
        if (useStrongBox && canPromptBiometric) add(KeystoreBacking(strongBox = true, biometric = true))
        if (canPromptBiometric) add(KeystoreBacking(strongBox = false, biometric = true))
        if (useStrongBox) add(KeystoreBacking(strongBox = true, biometric = false))
        add(KeystoreBacking(strongBox = false, biometric = false))
    }.distinct()

    val keypairBytes = RageNative.generatePqDeviceKeypair()
    var seed = ByteArray(0)
    val armoredPubkey: String
    try {
        val obj = JSONObject(String(keypairBytes, Charsets.UTF_8))
        seed = StanzaCrypto.b64StdDecode(obj.getString("seed_b64"))
        armoredPubkey = obj.getString("armored_pubkey")
    } finally {
        keypairBytes.fill(0)
    }

    try {
        if (seed.size != DevicePqIdentity.SEED_LEN) {
            throw DevicePqEnrollmentException("Generated PQ seed had ${seed.size} bytes; expected 32.")
        }

        val attempts = mutableListOf<Pair<KeystoreBacking, Throwable>>()
        for ((index, backing) in plan.withIndex()) {
            val attemptAlias = if (index == 0) alias else "$alias-fb$index"
            val sealed = runCatching {
                val secretKey = generateAesGcmKey(attemptAlias, backing)
                val cipher = Cipher.getInstance(DevicePqIdentity.AES_GCM_TRANSFORMATION).apply {
                    init(Cipher.ENCRYPT_MODE, secretKey)
                }
                val readyCipher = if (backing.biometric) {
                    val act = requireNotNull(activity) { "Biometric backing requires FragmentActivity" }
                    DevicePqIdentity.authenticateCipher(
                        activity = act,
                        cipher = cipher,
                        title = displayName,
                        subtitle = "Confirm to protect this device key",
                    )
                } else {
                    cipher
                }
                val ct = readyCipher.doFinal(seed)
                val iv = readyCipher.iv
                iv to ct
            }
            sealed.onSuccess { (iv, ct) ->
                val ivB64 = StanzaCrypto.b64StdEncode(iv)
                val ctB64 = StanzaCrypto.b64StdEncode(ct)
                val effectiveName = if (backing == plan.first()) displayName else
                    "$displayName · ${backing.describe()}"
                val now = System.currentTimeMillis()
                val recipient = StoredRecipient(
                    id = UUID.randomUUID().toString(),
                    kind = RecipientKind.DevicePq,
                    displayName = effectiveName,
                    createdAt = now,
                    lastUsedAt = now,
                    defaultEncrypt = true,
                    recoveryArmoredPubkey = armoredPubkey,
                    keystoreAlias = attemptAlias,
                    sealedSeedIvB64 = ivB64,
                    sealedSeedCtB64 = ctB64,
                    keystoreAuthBound = backing.biometric,
                    keystoreStrongBox = backing.strongBox,
                )
                val identity = DevicePqIdentity(
                    mockSeed = null,
                    armoredPubkey = armoredPubkey,
                    keystoreAlias = attemptAlias,
                    sealedSeedIvB64 = ivB64,
                    sealedSeedCtB64 = ctB64,
                    label = effectiveName,
                    authBound = backing.biometric,
                    strongBox = backing.strongBox,
                    activity = activity,
                )
                return@withContext recipient to identity
            }.onFailure { t ->
                // Clean up unused keystore alias on failure, and propagate explicit user cancellation immediately.
                deleteKeystoreAliasQuietly(attemptAlias)
                if (t is HardwareTapCancelledException) throw t
                Log.w(TAG, "Keystore AES-GCM fallback ${backing.describe()} failed: ${t.javaClass.simpleName}: ${t.message}")
                attempts.add(backing to t)
            }
        }

        val summary = attempts.joinToString("; ") { (b, t) ->
            "${b.describe()} -> ${t.javaClass.simpleName}: ${t.message ?: "no message"}"
        }
        throw DevicePqEnrollmentException(
            message = "All Keystore backings failed: $summary",
            cause = attempts.lastOrNull()?.second,
            attempts = attempts,
        )
    } finally {
        seed.fill(0)
    }
}

private fun generateAesGcmKey(alias: String, backing: KeystoreBacking): SecretKey {
    val specBuilder = KeyGenParameterSpec.Builder(
        alias,
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
        .setKeySize(256)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setRandomizedEncryptionRequired(true)

    if (backing.strongBox) {
        specBuilder.setIsStrongBoxBacked(true)
    }
    if (backing.biometric) {
        specBuilder.setUserAuthenticationRequired(true)
        // Validity = 0: every AES-GCM decrypt requires a fresh BiometricPrompt CryptoObject.
        specBuilder.setUserAuthenticationParameters(
            0,
            KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
        )
    }
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, DevicePqIdentity.ANDROID_KEYSTORE)
    generator.init(specBuilder.build())
    return generator.generateKey()
}

private fun deleteKeystoreAliasQuietly(alias: String) {
    runCatching {
        val ks = KeyStore.getInstance(DevicePqIdentity.ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
    }
}

fun isStrongBoxAvailable(context: Context): Boolean =
    context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

fun isBiometricEnrollable(context: Context): Boolean {
    val mgr = androidx.biometric.BiometricManager.from(context)
    val allowed = androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG or
        androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
    return mgr.canAuthenticate(allowed) == androidx.biometric.BiometricManager.BIOMETRIC_SUCCESS
}
