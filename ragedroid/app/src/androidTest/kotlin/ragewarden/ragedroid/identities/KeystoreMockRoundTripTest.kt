package ragewarden.ragedroid.identities

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertArrayEquals
import org.junit.Test
import org.junit.runner.RunWith
import ragewarden.ragedroid.jni.RageNative

@RunWith(AndroidJUnit4::class)
class KeystoreMockRoundTripTest {
    @Test
    fun mock_device_pq_identity_opens_a_real_mlkem1024x25519_stanza() {
        System.setProperty(MockHardware.ENV_VAR, "1")
        val identity = DevicePqIdentity.enrollMock("mock-pq")
        val recipients = """[{"type":"software_passphrase","armored_pubkey":"${identity.armoredPubkey}"}]"""
        val plaintext = "correct horse battery staple".toByteArray()
        val blob = RageNative.encryptToRecipients(plaintext, recipients.toByteArray(), "[]".toByteArray())
        val opened = RageNative.decryptWithIdentities(blob, arrayOf<KotlinIdentity>(identity))
        assertArrayEquals(plaintext, opened)
    }

    @Test
    fun a_kotlin_identity_is_called_back_through_the_jni_and_opens_its_stanza() {
        System.setProperty(MockHardware.ENV_VAR, "1")
        val identity = DevicePqIdentity.enrollMock("callback-pq")
        val wrapper = object : KotlinIdentity {
            override val displayLabel: String get() = "test callback PQ key"
            override suspend fun tryUnwrap(
                stanzaTag: String,
                stanzaArgs: Array<String>,
                stanzaBody: ByteArray,
            ): ByteArray? = identity.tryUnwrap(stanzaTag, stanzaArgs, stanzaBody)
        }
        val recipients = """[{"type":"software_passphrase","armored_pubkey":"${identity.armoredPubkey}"}]"""
        val plaintext = "minified callbacks still resolve".toByteArray()
        val blob = RageNative.encryptToRecipients(plaintext, recipients.toByteArray(), "[]".toByteArray())
        assertArrayEquals(plaintext, RageNative.decryptWithIdentities(blob, arrayOf<KotlinIdentity>(wrapper)))
    }
}
