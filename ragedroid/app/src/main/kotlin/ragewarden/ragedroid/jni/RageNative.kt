package ragewarden.ragedroid.jni

import ragewarden.ragedroid.identities.KotlinIdentity

object RageNative {
    init {
        System.loadLibrary("ragedroid_jni")
    }

    @JvmStatic
    external fun initTls(context: android.content.Context)

    @JvmStatic
    external fun smoke(): String

    @JvmStatic
    external fun selfTestPanic(): Int

    @JvmStatic
    external fun encrypt(plaintext: ByteArray, recipientPubkey: ByteArray): ByteArray

    @JvmStatic
    external fun encryptToRecipients(
        plaintext: ByteArray,
        recipientsJson: ByteArray,
        prfInputsJson: ByteArray,
    ): ByteArray

    /**
     * The canonical recipient-selection policy (`ragewarden_core::policy`),
     * shared with rageterm and ragemanifest. Do not reimplement the selection
     * in Kotlin -- three separate filters is what made items written on one
     * client cryptographically unopenable on another.
     *
     * [registryJson] and [localJson] are `registry::WireDocument` JSON;
     * [localPrfIdsJson] is a JSON array of registry ids whose authenticator
     * this device can evaluate during a wrap. Returns `policy::Selection` JSON:
     * `{"recipients": [...], "skipped": [{"id","kind","reason"}]}`.
     */
    @JvmStatic
    external fun selectEncryptRecipients(
        registryJson: ByteArray,
        localJson: ByteArray,
        localPrfIdsJson: ByteArray,
    ): ByteArray

    @JvmStatic
    external fun decryptWithSoftwareSecret(blob: ByteArray, armoredSecret: String): ByteArray

    /** A fresh hybrid PQ (`mlkem1024x25519-sha512`) secret key; [pubkeyFromArmoredSecret] gives its public key. */
    @JvmStatic
    external fun generateSoftwareIdentity(): String

    @JvmStatic
    external fun pubkeyFromArmoredSecret(armoredSecret: String): ByteArray

    @JvmStatic
    external fun totpGenerate(uriOrSecret: String): String

    @JvmStatic
    external fun register(
        serverUrl: String,
        email: String,
        password: String,
        name: String,
        kdfIterations: Int,
    ): ByteArray

    @JvmStatic
    external fun loginWithDevice(
        serverUrl: String,
        email: String,
        password: String,
        deviceName: String,
        deviceId: String,
        kdfPinJson: String?,
        allowLegacyKdf: Boolean,
    ): ByteArray

    /** New access/refresh tokens for [sessionBlob]; everything else is kept. */
    @JvmStatic
    external fun refreshSession(sessionBlob: ByteArray): ByteArray

    /** Raises the account's KDF to the current default server-side; returns the new session. */
    @JvmStatic
    external fun upgradeKdf(sessionBlob: ByteArray, password: String, deviceName: String): ByteArray

    /** Unlocked session blob, or an empty array when [password] is wrong. */
    @JvmStatic
    external fun unlockSession(lockedSessionBlob: ByteArray, password: String): ByteArray

    /** Drops any cached outer Bitwarden session keys from native memory on lock/logout. */
    @JvmStatic
    external fun clearSessionCache()

    @JvmStatic
    external fun fetchVaultRaw(sessionBlob: ByteArray): ByteArray

    @JvmStatic
    external fun decryptVault(sessionBlob: ByteArray, rawVault: ByteArray): ByteArray

    @JvmStatic
    external fun shapeCipher(sessionBlob: ByteArray, cipherJson: ByteArray, folderName: String?): ByteArray

    @JvmStatic
    external fun extractRageBlob(sessionBlob: ByteArray, cipherJson: String): ByteArray?

    @JvmStatic
    external fun buildRageCipher(
        sessionBlob: ByteArray,
        name: String,
        armoredBlob: String,
    ): ByteArray

    @JvmStatic
    external fun buildRageCipherInFolder(
        sessionBlob: ByteArray,
        name: String,
        armoredBlob: String,
        folderId: String?,
    ): ByteArray

    @JvmStatic
    external fun buildMetaCipher(
        sessionBlob: ByteArray,
        name: String,
        notes: String,
    ): ByteArray

    @JvmStatic
    external fun createCipher(sessionBlob: ByteArray, cipherInJson: ByteArray): ByteArray

    @JvmStatic
    external fun updateCipher(
        sessionBlob: ByteArray,
        cipherId: String,
        cipherInJson: ByteArray,
    ): ByteArray

    /** [unwrapStanza] that also knows the recipient's public key (`piv-x25519-v2` and `piv-p256`). */
    @JvmStatic
    external fun unwrapStanzaForRecipient(
        stanzaTag: String,
        stanzaArgs: Array<String>,
        stanzaBody: ByteArray,
        secret: ByteArray,
        recipientPublicKey: ByteArray,
    ): ByteArray

    /** Generates a 32-byte random PQ seed + `age1mlkem1024x255191...` pubkey as JSON `{ "seed_b64", "armored_pubkey" }`. */
    @JvmStatic
    external fun generatePqDeviceKeypair(): ByteArray

    /** Unwraps a `mlkem1024x25519-sha512` stanza with a 32-byte PQ seed; returns 32-byte FileKey or null if unmatched. */
    @JvmStatic
    external fun unwrapPqStanzaWithSeed(
        stanzaTag: String,
        stanzaArgs: Array<String>,
        stanzaBody: ByteArray,
        seedBytes: ByteArray,
    ): ByteArray?

    /**
     * Re-wraps a batch of armored blobs in one JNI call using a single derived
     * `HybridPqIdentity` and pre-validated `PreparedRecipients` across Rayon worker
     * threads. Returns UTF-8 JSON array of `{ok, blob?, no_matching, error?}`.
     */
    @JvmStatic
    external fun rewrapBatchWithSeed(
        seedBytes: ByteArray,
        recipientsJson: ByteArray,
        prfJson: ByteArray,
        blobsJson: ByteArray,
    ): ByteArray

    /** Derives and exports ONLY the public key + verification metadata for `(purpose, index)` as JSON `PublicKeyExport`. */
    @JvmStatic
    external fun exportRecoveryPublicKey(
        phrase: String,
        purpose: String,
        index: Int,
        label: String,
    ): ByteArray

    /** Derives a child PQ keypair for `(purpose, index)` as JSON `{ "armored_pubkey", "armored_secret" }`. */
    @JvmStatic
    external fun deriveRecoveryChild(
        phrase: String,
        purpose: String,
        index: Int,
    ): ByteArray

    /** Builds a compact `rw-pair://v1?...` pairing URI (without ephemeral nonce, safe to copy). */
    @JvmStatic
    external fun pairingUri(entryId: String, fingerprint: String, deviceName: String): String

    /** Generates a 256-bit ephemeral pairing nonce as 43-char canonical unpadded base64url. */
    @JvmStatic
    external fun generatePairingNonce(): String

    /** Builds a `rw-pair://v1?...&n=...` pairing URI carrying an ephemeral nonce (QR display only). */
    @JvmStatic
    external fun pairingUriWithNonce(
        entryId: String,
        fingerprint: String,
        deviceName: String,
        nonceB64: String,
    ): String

    /** Parses a `rw-pair://v1?...` pairing URI into JSON `{ "entry_id", "fingerprint", "device_name", "short_sas", "nonce"? }`. */
    @JvmStatic
    external fun parsePairingUri(uri: String): ByteArray

    /** Deterministic 8-hex-digit visual match code (`XXXX · XXXX`) derived via SHA-512. */
    @JvmStatic
    external fun shortSas(entryId: String, fingerprint: String): String

    /** Splits an `age1mlkem1024x255191...` public key into `frames` `rw-pub:` QR frames (JSON string array). */
    @JvmStatic
    external fun encodePubkeyFrames(armoredPubkey: String, frames: Int): ByteArray

    /** Reassembles and validates `rw-pub:` frames (JSON string array) into an `age1mlkem1024x255191...` key. */
    @JvmStatic
    external fun assemblePubkeyFrames(framesJson: ByteArray): String

    /** Validates an `age1mlkem1024x255191...` public key (rejecting classical `age1...` & ML-KEM-768) as JSON. */
    @JvmStatic
    external fun validateHybridPqPubkey(armoredPubkey: String): ByteArray

    @JvmStatic
    external fun generatePassword(length: Int, lowercase: Boolean, uppercase: Boolean, digits: Boolean, symbols: Boolean): String

    @JvmStatic
    external fun generatePassphrase(words: Int, separator: String): String

    @JvmStatic
    external fun generatePassphraseWith(words: Int, separator: String, capitalize: Boolean, includeNumber: Boolean): String

    @JvmStatic
    external fun buildCipher(
        sessionBlob: ByteArray,
        draftJson: ByteArray,
        armoredBlob: String?,
    ): ByteArray

    @JvmStatic
    external fun updateCipherPreserving(
        sessionBlob: ByteArray,
        cipherId: String,
        armoredBlob: String?,
        editJson: ByteArray,
        expectedRevision: String?,
    ): ByteArray

    /** `core::trust::review`: which registry keys this phone encrypts to, which wait for approval, the state to store. */
    @JvmStatic
    external fun registryReview(docJson: ByteArray, ownJson: ByteArray, stateJson: ByteArray): ByteArray

    /** Publishes this phone's entries (`publish`) and/or revokes one (`revoke`), revision-checked; `{doc, refused, revoked}`. */
    @JvmStatic
    external fun registryUpdate(sessionBlob: ByteArray, savedSync: ByteArray?, opJson: ByteArray): ByteArray

    /** The registry document read from its cipher alone. */
    @JvmStatic
    external fun registryFetch(sessionBlob: ByteArray, markerId: String): ByteArray

    /** Signs and CAS-publishes a `PairingAck` for `(targetId, targetFp)` using the scanned ephemeral nonce. */
    @JvmStatic
    external fun publishPairAck(
        sessionBlob: ByteArray,
        targetId: String,
        targetFp: String,
        scannerId: String,
        scannerFp: String,
        nonceB64: String,
        localRevokedJson: ByteArray,
        nowMs: Long,
    ): Boolean

    /** Polls a fresh vault for a verified `PairingAck` matching `(targetId, targetFp, nonceB64)`; returns scanner JSON or null. */
    @JvmStatic
    external fun pollPairAck(
        sessionBlob: ByteArray,
        targetId: String,
        targetFp: String,
        nonceB64: String,
        localRevokedJson: ByteArray,
    ): ByteArray?

    /** Best-effort CAS removal of consumed `pairAcks` addressed to `(targetId, targetFp)`. */
    @JvmStatic
    external fun consumePairAcks(
        sessionBlob: ByteArray,
        targetId: String,
        targetFp: String,
    )

    /** `[{descriptor, label}]`: recipients [newArmored] lacks that [oldArmored] had, revoked keys aside. */
    @JvmStatic
    external fun lostRecipients(oldArmored: String, newArmored: String, docJson: ByteArray): ByteArray

    @JvmStatic
    external fun entryFingerprint(entryJson: ByteArray): String

    /** The `age1…` public key of an X25519 secret held as bytes. */
    @JvmStatic
    external fun recoveryPubkey(armoredSecret: ByteArray): String

    /** Decrypts with an X25519 secret held as bytes, so the caller can wipe it. */
    @JvmStatic
    external fun decryptWithSecretBytes(blob: ByteArray, armoredSecret: ByteArray): ByteArray

    @JvmStatic
    external fun setFolder(
        sessionBlob: ByteArray,
        cipherId: String,
        folderId: String?,
    ): ByteArray

    /** The plaintext a rage blob seals for [fieldsJson] (field name -> value):
     *  the bare value for the item type's primary field alone, a v2 field map
     *  otherwise. Encrypt the result as the item's rage blob. */
    @JvmStatic
    external fun sealProtectedFields(cipherType: Int, fieldsJson: ByteArray): ByteArray

    /** One field out of a decrypted rage payload; "" is the primary field. */
    @JvmStatic
    external fun protectedField(cipherType: Int, plaintext: ByteArray, field: String): ByteArray

    /** JSON array of the fields the item's rage blob holds; no tap needed. */
    @JvmStatic
    external fun protectedFieldNames(sessionBlob: ByteArray, cipherJson: String): ByteArray

    /** An unprotected field's plaintext, or null when the item has none. */
    @JvmStatic
    external fun outerField(sessionBlob: ByteArray, cipherJson: String, field: String): ByteArray?

    @JvmStatic
    external fun historyRecord(
        sessionBlob: ByteArray,
        cipherId: String,
        priorPayloadArmored: String,
        recipientsSummaryJson: ByteArray,
        deleted: Boolean,
    ): ByteArray

    @JvmStatic
    external fun historyLoad(sessionBlob: ByteArray, cipherId: String): ByteArray

    @JvmStatic
    external fun decryptWithIdentities(
        blob: ByteArray,
        identities: Array<KotlinIdentity>,
    ): ByteArray

    @JvmStatic
    external fun unwrapStanza(
        stanzaTag: String,
        stanzaArgs: Array<String>,
        stanzaBody: ByteArray,
        secret: ByteArray,
    ): ByteArray

    @JvmStatic
    external fun x25519Diffie(privateKey: ByteArray, publicKey: ByteArray): ByteArray

    @JvmStatic
    external fun x25519PublicFromPrivate(privateKey: ByteArray): ByteArray

    @JvmStatic
    external fun generateRecoveryMnemonic(): ByteArray

    @JvmStatic
    external fun recoveryFromPhrase(phrase: String): ByteArray

    @JvmStatic
    external fun listFolders(sessionBlob: ByteArray): ByteArray

    /**
     * Runs one item or folder write ([opJson]) against the saved `/sync` copy
     * instead of the server: the queued requests as one JSON line, a newline,
     * then the patched copy.
     */
    @JvmStatic
    external fun offlineWrite(sessionBlob: ByteArray, savedSync: ByteArray, opJson: ByteArray): ByteArray

    /** Sends one queued request; a change to an item that moved meanwhile fails with `replay: conflict:`. */
    @JvmStatic
    external fun replayQueued(sessionBlob: ByteArray, requestJson: ByteArray): ByteArray

    @JvmStatic
    external fun createFolder(sessionBlob: ByteArray, name: String): ByteArray

    @JvmStatic
    external fun updateFolder(sessionBlob: ByteArray, folderId: String, name: String): ByteArray

    @JvmStatic
    external fun deleteFolder(sessionBlob: ByteArray, folderId: String): ByteArray

    @JvmStatic
    external fun deleteCipher(sessionBlob: ByteArray, cipherId: String): ByteArray
}

data class TotpCode(val code: String, val secondsRemaining: Int, val period: Int)

fun generateTotp(uriOrSecret: String): TotpCode {
    val parts = RageNative.totpGenerate(uriOrSecret).split(' ')
    check(parts.size == 3) { "totpGenerate returned malformed string" }
    return TotpCode(parts[0], parts[1].toInt(), parts[2].toInt())
}
