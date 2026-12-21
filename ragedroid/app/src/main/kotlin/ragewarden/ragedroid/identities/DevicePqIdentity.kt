package ragewarden.ragedroid.identities

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import ragewarden.ragedroid.jni.RageNative

/**
 * Hardware-backed post-quantum (`mlkem1024x25519-sha512`) device identity.
 *
 * A 32-byte hybrid PQ seed is sealed at enrolment under an `AndroidKeyStore`
 * AES-256-GCM key (`validity = 0` when biometric/screen-lock is enrolled).
 *
 * - Daily single-item use: checks the 4-byte `recipient_tag` BEFORE prompting
 *   biometrics, authenticates `CryptoObject(cipher)`, unseals the 32-byte seed,
 *   unwraps via `RageNative.unwrapPqStanzaWithSeed`, and zeroizes the seed in
 *   `finally`.
 * - Pairing batch (`withPairingBatch`): authenticates ONCE with an explicit
 *   purpose label, yields a [ScopedPqBatchIdentity] for the duration of
 *   `block`, and unconditionally zeroizes the seed in `finally`.
 */
class DevicePqIdentity(
    private val mockSeed: ByteArray?,
    val armoredPubkey: String,
    val keystoreAlias: String,
    val sealedSeedIvB64: String,
    val sealedSeedCtB64: String,
    private val label: String = "This phone (PQ)",
    val authBound: Boolean = false,
    val strongBox: Boolean = false,
    private val activity: FragmentActivity? = null,
    private val promptSubtitle: String = "Confirm to unlock this item",
) : KotlinIdentity {

    override val isMock: Boolean get() = mockSeed != null

    override val displayLabel: String get() = MockHardware.label(label, isMock)

    override val requiresPhysicalPresence: Boolean get() = authBound && !isMock

    override val transportHint: String? get() = if (authBound && !isMock) "this device" else null

    /** Base64 (standard, no-pad) 4-byte SHA-512 recipient tag matched before any prompt. */
    val expectedTagB64: String? by lazy { HybridPqUtil.recipientTagB64(armoredPubkey) }

    override suspend fun tryUnwrap(
        stanzaTag: String,
        stanzaArgs: Array<String>,
        stanzaBody: ByteArray,
    ): ByteArray? {
        if (!matchesHeader(stanzaTag, stanzaArgs)) return null

        val seed = unsealSeed(
            promptActivity = activity,
            promptTitle = displayLabel,
            promptSubtitle = promptSubtitle,
        )
        return try {
            RageNative.unwrapPqStanzaWithSeed(stanzaTag, stanzaArgs, stanzaBody, seed)
        } catch (t: Throwable) {
            throw HardwareTapFailedException(
                "$displayLabel matched the key tag but could not unwrap the stanza.",
                t,
            )
        } finally {
            seed.fill(0)
        }
    }

    /**
     * Runs ONE `BiometricPrompt` (`CryptoObject(cipher)`) explicitly naming
     * [purpose] (e.g. `"Pair & sync 24 items → Chrome · Linux"`), unseals the
     * 32-byte PQ seed into a transient [ScopedPqBatchIdentity] for [block],
     * and unconditionally wipes the seed in `finally`.
     */
    suspend fun <T> withPairingBatch(
        activity: FragmentActivity,
        purpose: String,
        block: suspend (KotlinIdentity) -> T,
    ): T {
        val seed = unsealSeed(
            promptActivity = activity,
            promptTitle = displayLabel,
            promptSubtitle = purpose,
        )
        val scoped = ScopedPqBatchIdentity(
            seed = seed,
            expectedTagB64 = expectedTagB64,
            displayLabel = displayLabel,
            isMock = isMock,
        )
        return try {
            block(scoped)
        } finally {
            scoped.wipe()
            seed.fill(0)
        }
    }

    internal fun matchesHeader(stanzaTag: String, stanzaArgs: Array<String>): Boolean {
        if (stanzaTag != StanzaTags.MLKEM1024_X25519_SHA512) return false
        if (stanzaArgs.size != 2) return false
        val tag = expectedTagB64 ?: return false
        return stanzaArgs[1] == tag
    }

    private suspend fun unsealSeed(
        promptActivity: FragmentActivity?,
        promptTitle: String,
        promptSubtitle: String,
    ): ByteArray {
        if (mockSeed != null) {
            MockHardware.requireEnabled("DevicePqIdentity mock seed")
            return mockSeed.copyOf()
        }
        val iv = runCatching { StanzaCrypto.b64StdDecode(sealedSeedIvB64) }.getOrNull()
        val ct = runCatching { StanzaCrypto.b64StdDecode(sealedSeedCtB64) }.getOrNull()
        if (iv == null || iv.size != GCM_IV_LEN || ct == null || ct.size != SEALED_SEED_LEN) {
            throw HardwareTapUnavailableException(
                "$displayLabel sealed key material is incomplete; re-enrol this device.",
            )
        }

        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val secretKey = keyStore.getKey(keystoreAlias, null) as? SecretKey
            ?: throw HardwareTapUnavailableException(
                "$displayLabel keystore key '$keystoreAlias' is gone. Use another device or your paper backup.",
            )

        val cipher = try {
            Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
        } catch (t: KeyPermanentlyInvalidatedException) {
            throw HardwareTapUnavailableException(
                "$displayLabel was invalidated after biometrics changed. Use another device or your paper backup.",
                t,
            )
        }

        val readyCipher = if (authBound) {
            val act = promptActivity ?: throw HardwareTapUnavailableException(
                "$displayLabel requires biometric confirmation. Open Ragewarden to unlock.",
            )
            authenticateCipher(act, cipher, promptTitle, promptSubtitle)
        } else {
            cipher
        }

        val seed = try {
            readyCipher.doFinal(ct)
        } catch (t: UserNotAuthenticatedException) {
            throw HardwareTapFailedException("$displayLabel needs fresh biometric confirmation.", t)
        } catch (t: KeyPermanentlyInvalidatedException) {
            throw HardwareTapUnavailableException(
                "$displayLabel was invalidated after biometrics changed.",
                t,
            )
        } catch (t: Throwable) {
            throw HardwareTapFailedException("$displayLabel failed to unseal device key.", t)
        }

        if (seed.size != SEED_LEN) {
            seed.fill(0)
            throw HardwareTapFailedException(
                "$displayLabel unsealed ${seed.size} bytes; expected $SEED_LEN.",
            )
        }
        return seed
    }

    companion object {
        internal const val ANDROID_KEYSTORE: String = "AndroidKeyStore"
        internal const val AES_GCM_TRANSFORMATION: String = "AES/GCM/NoPadding"
        internal const val GCM_IV_LEN: Int = 12
        internal const val GCM_TAG_BITS: Int = 128
        internal const val SEED_LEN: Int = 32
        internal const val SEALED_SEED_LEN: Int = SEED_LEN + 16

        internal suspend fun authenticateCipher(
            activity: FragmentActivity,
            cipher: Cipher,
            title: String,
            subtitle: String,
        ): Cipher = withContext(Dispatchers.Main) {
            suspendCancellableCoroutine { cont ->
                val executor = ContextCompat.getMainExecutor(activity)
                val callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        if (!cont.isActive) return
                        val unlocked = result.cryptoObject?.cipher
                        if (unlocked == null) {
                            cont.resumeWithException(
                                HardwareTapFailedException("$title unlocked without its cipher."),
                            )
                        } else {
                            cont.resume(unlocked)
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (!cont.isActive) return
                        val e = when (errorCode) {
                            BiometricPrompt.ERROR_USER_CANCELED,
                            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                            BiometricPrompt.ERROR_CANCELED,
                            -> HardwareTapCancelledException("Unlock cancelled.")
                            else -> HardwareTapFailedException("Unlock failed: $errString")
                        }
                        cont.resumeWithException(e)
                    }
                }
                val prompt = BiometricPrompt(activity, executor, callback)
                val info = BiometricPrompt.PromptInfo.Builder()
                    .setTitle(title)
                    .setSubtitle(subtitle)
                    .setAllowedAuthenticators(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                    )
                    .build()
                prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            }
        }

        fun enrollMock(label: String = "This phone (PQ)"): DevicePqIdentity {
            MockHardware.requireEnabled("DevicePqIdentity.enrollMock")
            val json = RageNative.generatePqDeviceKeypair()
            return try {
                val obj = org.json.JSONObject(String(json, Charsets.UTF_8))
                val seed = StanzaCrypto.b64StdDecode(obj.getString("seed_b64"))
                val pubkey = obj.getString("armored_pubkey")
                DevicePqIdentity(
                    mockSeed = seed,
                    armoredPubkey = pubkey,
                    keystoreAlias = "mock-device-pq",
                    sealedSeedIvB64 = "",
                    sealedSeedCtB64 = "",
                    label = label,
                    authBound = false,
                    strongBox = false,
                )
            } finally {
                json.fill(0)
            }
        }
    }
}

/**
 * Short-lived identity holding an already-unsealed 32-byte PQ seed for a single
 * pairing/sync batch. Always wiped by [DevicePqIdentity.withPairingBatch].
 *
 * Synchronized via [lock] so [tryUnwrap] and [rewrapBatch] can never race with
 * [wipe] or pass a zeroed seed into native crypto; post-wipe calls fail closed
 * with [IllegalStateException].
 */
internal class ScopedPqBatchIdentity(
    private val seed: ByteArray,
    private val expectedTagB64: String?,
    override val displayLabel: String,
    override val isMock: Boolean = false,
) : KotlinIdentity {
    private val lock = Any()
    private var wiped: Boolean = false

    override val requiresPhysicalPresence: Boolean get() = false

    override suspend fun tryUnwrap(
        stanzaTag: String,
        stanzaArgs: Array<String>,
        stanzaBody: ByteArray,
    ): ByteArray? = synchronized(lock) {
        check(!wiped) { "pairing batch expired" }
        val tag = expectedTagB64
        if (
            stanzaTag != StanzaTags.MLKEM1024_X25519_SHA512 ||
            stanzaArgs.size != 2 ||
            tag == null ||
            stanzaArgs[1] != tag
        ) {
            null
        } else {
            RageNative.unwrapPqStanzaWithSeed(stanzaTag, stanzaArgs, stanzaBody, seed)
        }
    }

    internal fun rewrapBatch(
        recipientsJson: ByteArray,
        prfJson: ByteArray,
        blobsJson: ByteArray,
    ): ByteArray = synchronized(lock) {
        check(!wiped) { "pairing batch expired" }
        RageNative.rewrapBatchWithSeed(seed, recipientsJson, prfJson, blobsJson)
    }

    fun wipe() = synchronized(lock) {
        if (!wiped) {
            wiped = true
            seed.fill(0)
        }
    }
}
