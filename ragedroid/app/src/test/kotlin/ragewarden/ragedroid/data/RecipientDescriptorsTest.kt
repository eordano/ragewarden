package ragewarden.ragedroid.data

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import ragewarden.ragedroid.model.RecipientKind
import java.io.File

/**
 * Cross-language contract with `jni/src/lib.rs::rage_recipient_descriptors`.
 *
 * The Rust golden tests `include_str!` this file and fail if a descriptor they
 * emit is not a literal in it (`assert_kotlin_goldens_agree`). Keep the
 * descriptor strings below as literals.
 */
class RecipientDescriptorsTest {

    private companion object {
        const val PIV = "piv-x25519-v2:S7Bvjg"
        const val PQ_1 = "mlkem1024x25519-sha512:pflh8w"
        const val PQ_2 = "mlkem1024x25519-sha512:wexHgg"
        const val PASSKEY = "webauthn-prf-v1:dGVzdC1jcmVkZW50aWFs"
        const val FIDO2 = "fido2-hmac:dGVzdC1jcmVkZW50aWFs"

        /** From Rust `recipient_descriptors_are_stable_for_fixed_inputs`. */
        val GOLDEN_MIXED = listOf(PQ_1, PQ_2, PIV)

        /** From Rust `recipient_descriptors_name_the_real_recipients`. */
        val GOLDEN_PASSKEY_AND_PQ = listOf(PQ_1, PASSKEY)

        /** From Rust `grease_stanza_is_not_a_recipient`. */
        val GOLDEN_SINGLE_PQ = listOf(PQ_1)

        /** From Rust `two_pq_recipients_are_two_descriptors`. */
        val GOLDEN_TWO_PQ = listOf(PQ_1, PQ_2)

        val ALL_GOLDEN = listOf(
            GOLDEN_MIXED,
            GOLDEN_PASSKEY_AND_PQ,
            GOLDEN_SINGLE_PQ,
            GOLDEN_TWO_PQ,
        )

        private fun loadPolicyVectorPubkey(entryId: String): String {
            val candidates = listOf(
                File("../core/tests/vectors/recipient_policy_v1.json"),
                File("../../core/tests/vectors/recipient_policy_v1.json"),
            )
            val file = candidates.first { it.isFile }
            val root = Json.parseToJsonElement(file.readText()).jsonObject
            val entries = root["registry"]!!.jsonObject["entries"]!!.jsonArray
            for (el in entries) {
                val obj = el.jsonObject
                if (obj["id"]?.jsonPrimitive?.content == entryId) {
                    return obj["recoveryArmoredPubkey"]!!.jsonPrimitive.content
                }
            }
            error("entry $entryId not found in recipient_policy_v1.json")
        }

        val PQ_1_PUBKEY: String by lazy { loadPolicyVectorPubkey("e-software") }
        val PQ_2_PUBKEY: String by lazy { loadPolicyVectorPubkey("e-recovery") }
    }

    private fun stored(
        kind: RecipientKind,
        id: String = "id-${kind.name}",
        pivPubkey: ByteArray? = null,
        recoveryArmoredPubkey: String? = null,
        fido2CredentialId: ByteArray? = null,
        passkeyCredentialId: ByteArray? = null,
    ) = StoredRecipient(
        id = id,
        kind = kind,
        displayName = kind.name,
        createdAt = 0L,
        lastUsedAt = 0L,
        pivPubkey = pivPubkey,
        recoveryArmoredPubkey = recoveryArmoredPubkey,
        fido2CredentialId = fido2CredentialId,
        fido2RpId = if (fido2CredentialId != null) "ragewarden" else null,
        passkeyCredentialId = passkeyCredentialId,
        passkeyRpId = if (passkeyCredentialId != null) "ragewarden" else null,
    )

    private val yubi = stored(RecipientKind.YubiKey, pivPubkey = ByteArray(32) { 0x07.toByte() })
    private val devicePq = stored(
        RecipientKind.DevicePq,
        id = "id-device-pq",
        recoveryArmoredPubkey = PQ_1_PUBKEY,
    )
    private val recoveryPq = stored(
        RecipientKind.Recovery,
        id = "id-recovery",
        recoveryArmoredPubkey = PQ_2_PUBKEY,
    )

    @Test
    fun piv_descriptor_matches_the_rust_golden_value() {
        assertEquals(listOf(PIV), RecipientDescriptors.forStored(yubi))
    }

    @Test
    fun device_pq_and_recovery_descriptors_match_the_rust_golden_values() {
        assertEquals(listOf(PQ_1), RecipientDescriptors.forStored(devicePq))
        assertEquals(listOf(PQ_2), RecipientDescriptors.forStored(recoveryPq))
    }

    @Test
    fun fido2_descriptor_uses_url_safe_unpadded_base64() {
        val r = stored(RecipientKind.Fido2, fido2CredentialId = "test-credential".toByteArray())
        assertEquals(listOf(FIDO2), RecipientDescriptors.forStored(r))
    }

    @Test
    fun malformed_or_missing_pq_pubkey_yields_no_descriptor() {
        assertTrue(RecipientDescriptors.forStored(stored(RecipientKind.DevicePq)).isEmpty())
        assertTrue(
            RecipientDescriptors.forStored(
                stored(
                    RecipientKind.Recovery,
                    recoveryArmoredPubkey = "age1nukguzqzgkpd087j2ju3v54x9rdhzfq6gwms9cw35lvdwq3chpuq6xz32k",
                ),
            ).isEmpty(),
        )
    }

    private fun assertAccountsForEveryDescriptor(
        descriptors: List<String>,
        result: RecipientDescriptors.Resolution,
    ) {
        assertEquals(
            "every descriptor must be matched, anonymous or unknown: $descriptors -> $result",
            descriptors.size,
            result.matched.size + result.anonymousSoftwareCount + result.unknownHardware.size,
        )
    }

    @Test
    fun resolve_separates_matched_and_unknown_devices() {
        val result = RecipientDescriptors.resolve(
            descriptors = GOLDEN_MIXED,
            stored = listOf(yubi, devicePq),
        )
        assertEquals(listOf(devicePq, yubi), result.matched)
        assertEquals(0, result.anonymousSoftwareCount)
        assertEquals(listOf(PQ_2), result.unknownHardware)
        assertAccountsForEveryDescriptor(GOLDEN_MIXED, result)
    }

    @Test
    fun resolve_names_every_enrolled_pq_and_hardware_recipient() {
        val result = RecipientDescriptors.resolve(
            descriptors = GOLDEN_MIXED,
            stored = listOf(yubi, devicePq, recoveryPq),
        )
        assertEquals(listOf(devicePq, recoveryPq, yubi), result.matched)
        assertEquals(0, result.anonymousSoftwareCount)
        assertEquals(emptyList<String>(), result.unknownHardware)
        assertAccountsForEveryDescriptor(GOLDEN_MIXED, result)
    }

    @Test
    fun resolve_counts_each_unmatched_pq_recipient_separately() {
        val result = RecipientDescriptors.resolve(GOLDEN_TWO_PQ, stored = emptyList())
        assertEquals(emptyList<StoredRecipient>(), result.matched)
        assertEquals(0, result.anonymousSoftwareCount)
        assertEquals(listOf(PQ_1, PQ_2), result.unknownHardware)
        assertAccountsForEveryDescriptor(GOLDEN_TWO_PQ, result)
    }

    @Test
    fun resolve_matches_a_passkey_recipient_alongside_device_pq() {
        val passkey =
            stored(RecipientKind.PasskeyPrf, passkeyCredentialId = "test-credential".toByteArray())
        val result = RecipientDescriptors.resolve(
            descriptors = GOLDEN_PASSKEY_AND_PQ,
            stored = listOf(passkey, devicePq),
        )
        assertEquals(listOf(devicePq, passkey), result.matched)
        assertEquals(0, result.anonymousSoftwareCount)
        assertEquals(emptyList<String>(), result.unknownHardware)
        assertAccountsForEveryDescriptor(GOLDEN_PASSKEY_AND_PQ, result)
    }

    @Test
    fun no_golden_vector_carries_a_grease_descriptor() {
        ALL_GOLDEN.forEach { golden ->
            val grease = golden.filter { it.substringBefore(':').endsWith("-grease") }
            assertEquals("grease leaked into a golden vector: $golden", emptyList<String>(), grease)
        }
    }
}
