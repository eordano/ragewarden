package ragewarden.ragedroid.identities

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * HW-02: DevicePq seals its 32-byte hybrid PQ seed under an auth-bound AES-256-GCM
 * Keystore key with validity = 0, so it prompts via CryptoObject on every daily use
 * and does not require a separate up-front coordinator biometric prompt.
 */
@RunWith(RobolectricTestRunner::class)
class KeystorePerUseTest {
    private fun identity(authBound: Boolean) = DevicePqIdentity(
        mockSeed = null,
        armoredPubkey = "age1mlkem1024x255191fixture",
        keystoreAlias = "alias-1",
        sealedSeedIvB64 = "AAAAAAAAAAAAAAAA",
        sealedSeedCtB64 = "BBBBBBBBBBBBBBBB",
        authBound = authBound,
    )

    @Test
    @Config(sdk = [35])
    fun an_auth_bound_device_pq_key_brings_its_own_crypto_object_prompt() {
        val id = identity(authBound = true)
        assertFalse(IdentitySet(listOf(id), emptyList()).biometricRequired)
        assertTrue("still a deliberate action", id.requiresPhysicalPresence)
    }

    @Test
    @Config(sdk = [34])
    fun an_unbound_device_pq_key_does_not_require_biometrics() {
        val id = identity(authBound = false)
        assertFalse(IdentitySet(listOf(id), emptyList()).biometricRequired)
        assertFalse(id.requiresPhysicalPresence)
    }
}
