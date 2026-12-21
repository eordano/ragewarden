package ragewarden.ragedroid.identities

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext

interface KotlinIdentity {
    val displayLabel: String

    /**
     * True when this identity's "hardware" is simulated. Mocks must be visibly
     * labelled everywhere they surface and can only exist in a debug build with
     * [MockHardware.enabled] -- see MockHardware.kt.
     */
    val isMock: Boolean get() = false

    /**
     * True when unwrapping through this identity costs a deliberate physical
     * action on off-CPU hardware (YubiKey touch, authenticator user-presence,
     * biometric-bound Keystore key). False means the unwrap is a silent
     * software/TEE operation the user is not asked to consent to -- the UI must
     * not claim a tap happened for those.
     */
    val requiresPhysicalPresence: Boolean get() = false

    /** Short transport hint for the tap prompt, e.g. "NFC · USB-C". */
    val transportHint: String? get() = null

    suspend fun tryUnwrap(
        stanzaTag: String,
        stanzaArgs: Array<String>,
        stanzaBody: ByteArray,
    ): ByteArray?

    fun tryUnwrapBlocking(
        stanzaTag: String,
        stanzaArgs: Array<String>,
        stanzaBody: ByteArray,
    ): ByteArray? = try {
        runBlocking(Dispatchers.IO) {
            withContext(Dispatchers.IO) {
                tryUnwrap(stanzaTag, stanzaArgs, stanzaBody)
            }
        }
    } catch (t: HardwareTapException) {
        HardwareFailures.record(t)
        throw t
    }
}

/**
 * The JNI layer clears a Kotlin exception thrown inside an identity callback
 * and reports a generic decrypt failure, so the typed hardware error (wrong
 * key, timeout, cancel) is recorded here, on the decrypting thread -- the JNI
 * calls back on the thread that called decrypt -- for the caller to rethrow.
 */
object HardwareFailures {
    private val last = ThreadLocal<HardwareTapException?>()

    fun record(t: HardwareTapException) = last.set(t)

    fun clear() = last.remove()

    /** The typed failure behind [decryptFailure], if an identity recorded one; else [decryptFailure]. */
    fun rethrowable(decryptFailure: Throwable): Throwable = (last.get() ?: decryptFailure).also { last.remove() }
}

object StanzaTags {
    const val MLKEM1024_X25519_SHA512: String = "mlkem1024x25519-sha512"
    const val ARGON2ID_V2: String = "argon2id-v2"
    const val PIV_P256: String = "piv-p256"
    const val PIV_X25519_V2: String = "piv-x25519-v2"
    const val FIDO2_HMAC: String = "fido2-hmac"
    const val WEBAUTHN_PRF_V1: String = "webauthn-prf-v1"

    fun isSoftwareDescriptor(descriptor: String): Boolean =
        descriptor == ARGON2ID_V2

    /**
     * PRF-family stanzas (`fido2-hmac`, `webauthn-prf-v1`) carry 4 args
     * (including the per-encryption wrap salt; `core/src/stanza_format.rs`,
     * `PRF_ARGS_CURRENT`).
     */
    const val PRF_ARGS_CURRENT: Int = 4

    fun isPrfArity(n: Int): Boolean = n == PRF_ARGS_CURRENT
}
