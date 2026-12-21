package ragewarden.ragedroid.data

import ragewarden.ragedroid.identities.HybridPqUtil
import ragewarden.ragedroid.identities.StanzaCrypto
import ragewarden.ragedroid.identities.StanzaTags
import ragewarden.ragedroid.identities.YubiKeyPivIdentity
import ragewarden.ragedroid.model.RecipientKind

/**
 * The Kotlin half of the recipient descriptors the JNI layer parses out of a
 * ragewarden v2 header (`jni/src/lib.rs::rage_recipient_descriptors`).
 *
 * Every value below byte-matches what core writes:
 *  - `mlkem1024x25519-sha512`: `STANDARD_NO_PAD(sha512("mlkem1024x25519-sha512:tag" || ek || x25519_pk)[..4])`
 *  - `piv-x25519-v2` (32-byte X25519) / `piv-p256` (33-byte SEC1 P-256): `STANDARD_NO_PAD(sha256(pubkey)[..4])`
 *  - `fido2-hmac` / `webauthn-prf-v1`: `URL_SAFE_NO_PAD(credential_id)`
 */
object RecipientDescriptors {

    /** Descriptors this stored recipient could satisfy. */
    fun forStored(r: StoredRecipient): List<String> = buildList {
        when (r.kind) {
            RecipientKind.YubiKey -> {
                val pub = r.pivPubkey
                if (pub != null && pub.size == 32) {
                    val tag = YubiKeyPivIdentity.expectedRecipientTag(pub)
                    add("${StanzaTags.PIV_X25519_V2}:${StanzaCrypto.b64StdEncode(tag)}")
                } else if (pub != null && pub.size == 33) {
                    val tag = YubiKeyPivIdentity.expectedRecipientTag(pub)
                    add("${StanzaTags.PIV_P256}:${StanzaCrypto.b64StdEncode(tag)}")
                }
            }
            RecipientKind.DevicePq,
            RecipientKind.Recovery,
            RecipientKind.Software,
            -> {
                r.recoveryArmoredPubkey?.let { pk ->
                    HybridPqUtil.descriptor(pk)?.let(::add)
                }
            }
            RecipientKind.Fido2 -> {
                r.fido2CredentialId?.takeIf { it.isNotEmpty() }?.let {
                    add("${StanzaTags.FIDO2_HMAC}:${StanzaCrypto.b64UrlEncode(it)}")
                }
                r.passkeyCredentialId?.takeIf { it.isNotEmpty() }?.let {
                    add("${StanzaTags.WEBAUTHN_PRF_V1}:${StanzaCrypto.b64UrlEncode(it)}")
                }
            }
            RecipientKind.PasskeyPrf -> {
                val pqPub = r.recoveryArmoredPubkey
                if (pqPub != null) {
                    HybridPqUtil.descriptor(pqPub)?.let(::add)
                }
                (r.passkeyCredentialId ?: r.fido2CredentialId)?.takeIf { it.isNotEmpty() }?.let {
                    add("${StanzaTags.WEBAUTHN_PRF_V1}:${StanzaCrypto.b64UrlEncode(it)}")
                }
                if (r.passkeyCredentialId != null) {
                    r.fido2CredentialId?.takeIf { it.isNotEmpty() }?.let {
                        add("${StanzaTags.FIDO2_HMAC}:${StanzaCrypto.b64UrlEncode(it)}")
                    }
                }
            }
        }
    }

    /**
     * `fido2-hmac` wraps in an item's header that belong to a passkey since
     * moved to [RecipientKind.PasskeyPrf]: re-encrypting the item writes them
     * as `webauthn-prf-v1`.
     */
    fun movedPasskeyWraps(itemDescriptors: List<String>, local: List<ragewarden.ragedroid.model.Recipient>): Int {
        val moved = local.filter { it.kind == RecipientKind.PasskeyPrf }
            .flatMap { it.descriptors }
            .filter { it.startsWith("${StanzaTags.FIDO2_HMAC}:") }
            .toSet()
        return itemDescriptors.count { it in moved }
    }

    data class Resolution(
        /** Enrolled recipients that provably appear in the blob header. */
        val matched: List<StoredRecipient>,
        /**
         * Number of `X25519`/`scrypt` stanzas: software or paper recipients that
         * can open the item but cannot be named from the header.
         */
        val anonymousSoftwareCount: Int,
        /** Hardware descriptors present in the blob that no local recipient matches. */
        val unknownHardware: List<String>,
    )

    fun resolve(
        descriptors: List<String>,
        stored: List<StoredRecipient>,
    ): Resolution {
        val byDescriptor = mutableMapOf<String, StoredRecipient>()
        stored.forEach { r -> forStored(r).forEach { byDescriptor.putIfAbsent(it, r) } }

        val matched = LinkedHashMap<String, StoredRecipient>()
        var anonymous = 0
        val unknown = mutableListOf<String>()
        for (d in descriptors) {
            val hit = byDescriptor[d]
            if (hit != null) {
                matched[hit.id] = hit
            } else if (StanzaTags.isSoftwareDescriptor(d)) {
                anonymous += 1
            } else {
                unknown += d
            }
        }
        return Resolution(
            matched = matched.values.toList(),
            anonymousSoftwareCount = anonymous,
            unknownHardware = unknown,
        )
    }
}
