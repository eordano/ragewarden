package ragewarden.ragedroid.identities

import androidx.fragment.app.FragmentActivity
import ragewarden.ragedroid.data.RecipientStore
import ragewarden.ragedroid.data.StoredRecipient
import ragewarden.ragedroid.model.RecipientKind

/**
 * The set of identities a given surface can actually drive right now, plus an
 * honest account of everything it could not.
 *
 * [skipped] is load-bearing, not diagnostics decoration: the prompt must be able
 * to say "your YubiKey is enrolled but this keyboard cannot reach it" instead of
 * silently handing age a shorter list and letting it fall through to whatever
 * software recipient is left.
 */
data class IdentitySet(
    val identities: List<KotlinIdentity>,
    val skipped: List<SkippedRecipient>,
) {
    /** At least one identity costs a deliberate physical action. */
    val hardwareTapRequired: Boolean get() = identities.any { it.requiresPhysicalPresence }

    /**
     * `DevicePqIdentity` uses per-use `BiometricPrompt.CryptoObject(cipher)`
     * directly inside `tryUnwrap` (validity = 0) after matching the 4-byte tag,
     * so no pre-decrypt 30-second window prompt is needed.
     */
    val biometricRequired: Boolean get() = false

    val containsMock: Boolean get() = identities.any { it.isMock }

    /** Label for the tap prompt: prefer the identity that costs a real action. */
    val promptLabel: String get() =
        identities.firstOrNull { it.requiresPhysicalPresence }?.displayLabel
            ?: identities.firstOrNull()?.displayLabel
            ?: "no usable recipient"

    val transportHint: String? get() =
        identities.firstOrNull { it.requiresPhysicalPresence }?.transportHint

    /**
     * True when every usable local identity is an auth-bound on-device PQ key
     * (`DevicePqIdentity`) whose own OS `BiometricPrompt` carries the explicit
     * user confirmation, so no redundant in-app "Authorize" card is needed.
     */
    val isBiometricDirect: Boolean get() =
        identities.isNotEmpty() && identities.all { it is DevicePqIdentity && it.authBound && !it.isMock }

    val isEmpty: Boolean get() = identities.isEmpty()
}

/**
 * Turns stored recipients into live identities.
 *
 * Before this existed, `localIdentities` returned *only* `AndroidKeystoreIdentity`
 * and its KDoc claimed the UI orchestrated the hardware kinds separately -- no UI
 * did, so `YubiKeyPivIdentity`, `Fido2HmacIdentity` and `PasskeyIdentity` were
 * constructed at enrolment and thrown away, and the only enforceable second
 * factor in the product was a TEE key behind a 30-second biometric window.
 *
 * [resolve] is the one place that decides what a surface can do. It takes the
 * [activity] explicitly because a YubiKey needs an Activity to start NFC
 * discovery and Credential Manager needs one to show its sheet; passing null is
 * how a non-Activity surface (the IME) declares its limits and gets told, per
 * recipient, what it cannot do.
 */
object IdentityResolver {

    /**
     * @param onlyRecipientIds when non-null, restrict to these recipient ids --
     *   used by the multi-identity picker so "unlock with *this* key" means it.
     * @param pinProvider suspends to collect a PIV PIN. Null means no PIN can be
     *   collected on this surface; YubiKey recipients are then reported as
     *   skipped rather than being handed an identity that returns null and
     *   silently defers to the next recipient.
     */
    fun resolve(
        recipientStore: RecipientStore,
        accountId: String,
        activity: FragmentActivity?,
        pinProvider: (suspend () -> CharArray)? = null,
        onlyRecipientIds: Set<String>? = null,
        purpose: String? = null,
    ): IdentitySet {
        if (accountId.isBlank()) {
            return IdentitySet(emptyList(), emptyList())
        }
        val identities = mutableListOf<KotlinIdentity>()
        val skipped = mutableListOf<SkippedRecipient>()

        for (stored in recipientStore.forAccount(accountId)) {
            if (onlyRecipientIds != null && stored.id !in onlyRecipientIds) continue
            when (stored.kind) {
                RecipientKind.DevicePq -> addDevicePq(stored, activity, purpose, identities, skipped)
                RecipientKind.YubiKey -> addYubiKey(stored, activity, pinProvider, identities, skipped)
                RecipientKind.Fido2,
                RecipientKind.PasskeyPrf,
                -> addFido2(stored, activity, identities, skipped)
                RecipientKind.Recovery -> skipped += SkippedRecipient(
                    recipientId = stored.id,
                    label = stored.displayName,
                    reason = "Paper backup is only usable through Settings → Recover.",
                )
                RecipientKind.Software -> skipped += SkippedRecipient(
                    recipientId = stored.id,
                    label = stored.displayName,
                    reason = "Software-only key; not usable for daily tap.",
                )
            }
        }
        return IdentitySet(identities, skipped)
    }

    /** Returns the primary local [DevicePqIdentity] for pairing/sync batches, or null. */
    fun resolveDevicePq(
        recipientStore: RecipientStore,
        accountId: String,
        activity: FragmentActivity?,
    ): DevicePqIdentity? {
        val stored = recipientStore.forAccount(accountId)
            .firstOrNull { it.kind == RecipientKind.DevicePq && !it.keystoreAlias.isNullOrBlank() }
            ?: return null
        val pub = stored.recoveryArmoredPubkey ?: return null
        val alias = stored.keystoreAlias ?: return null
        val iv = stored.sealedSeedIvB64 ?: return null
        val ct = stored.sealedSeedCtB64 ?: return null
        if (!HybridPqUtil.isValidPubkey(pub)) return null
        val authBound = stored.keystoreAuthBound
            ?: (activity != null && BiometricGate.isEnrolled(activity))
        return DevicePqIdentity(
            mockSeed = null,
            armoredPubkey = pub,
            keystoreAlias = alias,
            sealedSeedIvB64 = iv,
            sealedSeedCtB64 = ct,
            label = stored.displayName,
            authBound = authBound,
            strongBox = stored.keystoreStrongBox,
            activity = activity,
        )
    }

    private fun addDevicePq(
        stored: StoredRecipient,
        activity: FragmentActivity?,
        purpose: String?,
        out: MutableList<KotlinIdentity>,
        skipped: MutableList<SkippedRecipient>,
    ) {
        val pub = stored.recoveryArmoredPubkey
        val alias = stored.keystoreAlias
        val iv = stored.sealedSeedIvB64
        val ct = stored.sealedSeedCtB64
        if (pub.isNullOrBlank() || !HybridPqUtil.isValidPubkey(pub) ||
            alias.isNullOrBlank() || iv.isNullOrBlank() || ct.isNullOrBlank()
        ) {
            skipped += SkippedRecipient(
                stored.id,
                stored.displayName,
                "Device PQ key material incomplete; re-enrol this device.",
            )
            return
        }
        val authBound = stored.keystoreAuthBound
            ?: (activity != null && BiometricGate.isEnrolled(activity))
        out += DevicePqIdentity(
            mockSeed = null,
            armoredPubkey = pub,
            keystoreAlias = alias,
            sealedSeedIvB64 = iv,
            sealedSeedCtB64 = ct,
            label = stored.displayName,
            authBound = authBound,
            strongBox = stored.keystoreStrongBox,
            activity = activity,
            promptSubtitle = purpose?.takeIf { it.isNotBlank() } ?: "Confirm to unlock this item",
        )
    }

    private fun addYubiKey(
        stored: StoredRecipient,
        activity: FragmentActivity?,
        pinProvider: (suspend () -> CharArray)?,
        out: MutableList<KotlinIdentity>,
        skipped: MutableList<SkippedRecipient>,
    ) {
        val pub = stored.pivPubkey
        if (pub == null || (pub.size != PIV_X25519_LEN && !P256.isCompressedPoint(pub))) {
            skipped += SkippedRecipient(
                stored.id,
                stored.displayName,
                "Stored PIV public key is ${pub?.size ?: 0} bytes; expected a 32-byte X25519 or 33-byte P-256 key.",
            )
            return
        }
        if (activity == null) {
            skipped += SkippedRecipient(
                stored.id,
                stored.displayName,
                "This surface has no Activity, so no NFC/USB reader can be started. " +
                    "Open the item in Ragewarden.",
            )
            return
        }
        if (pinProvider == null) {
            skipped += SkippedRecipient(
                stored.id,
                stored.displayName,
                "No PIV PIN prompt is available on this surface.",
            )
            return
        }
        out += YubiKeyPivIdentity(
            mockSecret = null,
            expectedPublicKey = pub,
            serial = (stored.pivSerial ?: 0).toUInt(),
            slot = (stored.pivSlot ?: 0.toByte()).toUByte(),
            label = stored.displayName,
            activity = activity,
            pinProvider = pinProvider,
        )
    }

    /**
     * Handles `RecipientKind.Fido2` AND `RecipientKind.PasskeyPrf`, which is
     * why the name is narrower than the job. Enrolment
     * (`PasskeyEnrollmentReal.enrollPasskeyWithPrf`) writes the `fido2*` fields
     * and `collectActiveRecipients` maps them to `WireRecipient.Fido2HmacSecret`,
     * i.e. `fido2-hmac` stanzas -- so [Fido2HmacIdentity] is what unwraps them.
     * The `passkey*` fields exist for `webauthn-prf-v1` blobs (nothing in this
     * app writes them today, but core emits that tag and other clients may).
     * Build whichever identities the stored material supports; each one only
     * claims stanzas whose credential id matches, so listing both is safe.
     */
    private fun addFido2(
        stored: StoredRecipient,
        activity: FragmentActivity?,
        out: MutableList<KotlinIdentity>,
        skipped: MutableList<SkippedRecipient>,
    ) {
        if (activity == null) {
            skipped += SkippedRecipient(
                stored.id,
                stored.displayName,
                "Credential Manager needs an Activity; this surface has none. " +
                    "Open the item in Ragewarden.",
            )
            return
        }
        val unavailable = passkeyUnavailableReason()
        var added = false

        val fidoCred = stored.fido2CredentialId
        val fidoRp = stored.fido2RpId
        if (fidoCred != null && fidoCred.isNotEmpty() && !fidoRp.isNullOrBlank()) {
            out += Fido2HmacIdentity(
                mockHmacKey = null,
                credentialId = fidoCred,
                rpId = fidoRp,
                activity = activity,
                label = stored.displayName,
            )
            added = true
        }

        val pkCred = stored.passkeyCredentialId
        val pkRp = stored.passkeyRpId
        if (pkCred != null && pkCred.isNotEmpty() && !pkRp.isNullOrBlank()) {
            val identity = passkeyIdentityForUse(
                credentialId = pkCred,
                rpId = pkRp,
                label = stored.displayName,
                activity = activity,
            )
            if (identity != null) {
                out += identity
                added = true
            } else {
                skipped += SkippedRecipient(
                    stored.id,
                    stored.displayName,
                    unavailable ?: "This build cannot drive WebAuthn PRF passkeys.",
                )
            }
        }

        if (!added && skipped.none { it.recipientId == stored.id }) {
            skipped += SkippedRecipient(
                stored.id,
                stored.displayName,
                "Stored FIDO2 recipient has no credential id / rp id.",
            )
        }
    }

    private const val PIV_X25519_LEN = 32
}
