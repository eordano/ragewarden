package ragewarden.ragedroid.data

import ragewarden.ragedroid.identities.PasskeyRp
import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import ragewarden.ragedroid.identities.MockHardware
import ragewarden.ragedroid.model.Recipient
import ragewarden.ragedroid.model.RecipientKind

@Serializable
data class StoredRecipient(
    val id: String,
    val kind: RecipientKind,
    val displayName: String,
    val createdAt: Long,
    val lastUsedAt: Long,
    val defaultEncrypt: Boolean = true,
    val pivPubkey: ByteArray? = null,
    val pivSerial: Int? = null,
    val pivSlot: Byte? = null,
    val fido2CredentialId: ByteArray? = null,
    val fido2RpId: String? = null,
    val fido2Salt: ByteArray? = null,
    val passkeyCredentialId: ByteArray? = null,
    val passkeyRpId: String? = null,
    val passkeySalt: ByteArray? = null,
    /** The passkey's own P-256 public key, SPKI DER, published so a browser can verify its assertions. */
    val passkeyPublicKeySpki: ByteArray? = null,
    /** Armored `age1mlkem1024x255191...` public key used by `DevicePq`, `Recovery`, and `Software`. */
    val recoveryArmoredPubkey: String? = null,
    /** AES-256-GCM key alias in `AndroidKeyStore` sealing the 32-byte `DevicePq` seed. */
    val keystoreAlias: String? = null,
    /** Base64 12-byte GCM IV for the sealed `DevicePq` seed. */
    val sealedSeedIvB64: String? = null,
    /** Base64 48-byte AES-256-GCM ciphertext+tag of the 32-byte `DevicePq` seed. */
    val sealedSeedCtB64: String? = null,
    /** True when the Keystore AES-256-GCM key requires biometric/device-credential auth (`validity = 0`). */
    val keystoreAuthBound: Boolean? = null,
    /** True when the Keystore AES-256-GCM key is backed by StrongBox hardware. */
    val keystoreStrongBox: Boolean = false,
    /**
     * True when this recipient's "hardware" is simulated. Mock recipients are
     * never published to the cross-device registry, are dropped by
     * [RecipientStore.forAccount] outside a mock-enabled debug build, and render
     * with [MockHardware.LABEL_PREFIX].
     */
    val mock: Boolean = false,
) {
    override fun equals(other: Any?): Boolean = other is StoredRecipient && other.id == id
    override fun hashCode(): Int = id.hashCode()

    /**
     * A passkey this app enrolled as [RecipientKind.Fido2] -- every one before
     * the PasskeyPrf kind was used -- as a [RecipientKind.PasskeyPrf]: new
     * wraps use `webauthn-prf-v1`. The `fido2*` fields stay, so the
     * `fido2-hmac` stanzas already written to it keep opening until the items
     * are re-encrypted.
     */
    fun migratedToPasskeyPrf(): StoredRecipient {
        check(kind == RecipientKind.Fido2) { "only a Fido2-kind passkey moves to PasskeyPrf" }
        return copy(
            kind = RecipientKind.PasskeyPrf,
            passkeyCredentialId = passkeyCredentialId ?: fido2CredentialId,
            passkeyRpId = passkeyRpId ?: fido2RpId,
            passkeySalt = passkeySalt ?: fido2Salt,
        )
    }

    /** A credential stored without its RP id was made for [PasskeyRp.LEGACY_ID]. */
    fun withRpDefaults(): StoredRecipient = copy(
        fido2RpId = fido2RpId ?: PasskeyRp.LEGACY_ID.takeIf { fido2CredentialId?.isNotEmpty() == true },
        passkeyRpId = passkeyRpId ?: PasskeyRp.LEGACY_ID.takeIf { passkeyCredentialId?.isNotEmpty() == true },
    )
}

class RecipientStore(context: Context) {
    private var activeAccountId: String? = null

    private val mutex = Mutex()

    private val prefs = KeystorePrefs(
        context = context.applicationContext,
        prefsName = "ragewarden.recipients.v2",
        keyAlias = "ragewarden.recipients.aead.v1",
    )

    private val _flow = MutableStateFlow<List<StoredRecipient>>(emptyList())
    val flow: StateFlow<List<StoredRecipient>> = _flow.asStateFlow()

    private val filteredCache = java.util.concurrent.ConcurrentHashMap<String, Pair<Boolean, List<StoredRecipient>>>()

    fun forAccount(accountId: String): List<StoredRecipient> {
        if (accountId.isBlank()) return emptyList()
        val mockAllowed = MockHardware.enabled()
        filteredCache[accountId]?.let { (cachedMock, list) ->
            if (cachedMock == mockAllowed) return list
        }
        val filtered = loadAll(accountId)
            // A mock recipient persisted by a debug build must not become live if
            // the same profile is ever read by a release build.
            .filterNot { it.mock && !mockAllowed }
        filteredCache[accountId] = mockAllowed to filtered
        return filtered
    }

    suspend fun setActiveAccount(accountId: String?) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                activeAccountId = accountId
                _flow.value = loadAll(accountId)
            }
        }
    }

    suspend fun add(accountId: String, recipient: StoredRecipient) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val current = loadAll(accountId).toMutableList()
                current.removeAll { it.id == recipient.id }
                current.add(recipient)
                save(accountId, current)
                if (accountId == activeAccountId) _flow.value = current
            }
        }
    }

    suspend fun remove(accountId: String, recipientId: String) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val current = loadAll(accountId).filterNot { it.id == recipientId }
                save(accountId, current)
                if (accountId == activeAccountId) _flow.value = current
            }
        }
    }

    suspend fun setDefaultEncrypt(accountId: String, recipientId: String, defaultEncrypt: Boolean) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val current = loadAll(accountId).map {
                    if (it.id == recipientId) it.copy(defaultEncrypt = defaultEncrypt) else it
                }
                save(accountId, current)
                if (accountId == activeAccountId) _flow.value = current
            }
        }
    }

    suspend fun touch(
        accountId: String,
        recipientId: String,
        now: Long = System.currentTimeMillis(),
    ) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val current = loadAll(accountId).map {
                    if (it.id == recipientId) it.copy(lastUsedAt = now) else it
                }
                save(accountId, current)
                if (accountId == activeAccountId) _flow.value = current
            }
        }
    }

    suspend fun clearAccount(accountId: String) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                prefs.remove(prefKey(accountId))
                accountCache.remove(accountId)
                filteredCache.remove(accountId)
                if (accountId == activeAccountId) _flow.value = emptyList()
            }
        }
    }

    private val unreadableAccounts = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
    private val accountCache = java.util.concurrent.ConcurrentHashMap<String, List<StoredRecipient>>()

    fun isUnreadable(accountId: String): Boolean = accountId in unreadableAccounts

    private fun loadAll(accountId: String?): List<StoredRecipient> {
        if (accountId.isNullOrBlank()) return emptyList()
        accountCache[accountId]?.let { return it }
        val raw = try {
            prefs.getString(prefKey(accountId), null)
        } catch (e: StoreUnreadableException) {
            unreadableAccounts += accountId
            return emptyList()
        } ?: return emptyList<StoredRecipient>().also { accountCache[accountId] = it }
        return try {
            decodeStored(raw).also {
                unreadableAccounts -= accountId
                accountCache[accountId] = it
            }
        } catch (e: Exception) {
            unreadableAccounts += accountId
            emptyList()
        }
    }

    private fun save(accountId: String, list: List<StoredRecipient>) {
        if (accountId in unreadableAccounts) {
            throw StoreUnreadableException("recipients", IllegalStateException("refusing to overwrite an unreadable recipient list"))
        }
        prefs.putString(prefKey(accountId), JSON.encodeToString(list))
        accountCache[accountId] = list.toList()
        filteredCache.remove(accountId)
    }

    fun resetUnreadable(accountId: String) {
        prefs.remove(prefKey(accountId))
        unreadableAccounts -= accountId
        accountCache.remove(accountId)
        filteredCache.remove(accountId)
        if (accountId == activeAccountId) _flow.value = emptyList()
    }

    private fun prefKey(accountId: String): String = "recipients:$accountId"

    companion object {
        private val JSON = Json { ignoreUnknownKeys = true; encodeDefaults = true }

        internal fun decodeStored(raw: String): List<StoredRecipient> =
            JSON.decodeFromString<List<StoredRecipient>>(raw).map(StoredRecipient::withRpDefaults)
    }
}

fun StoredRecipient.toUiRecipient(): Recipient = Recipient(
    id = id,
    kind = kind,
    name = MockHardware.label(displayName, mock),
    serial = pivSerial?.toString() ?: "",
    fingerprint = fingerprintShort(),
    enrolled = "",
    lastUsed = "",
    slot = pivSlot?.let { "0x%02x".format(it.toInt() and 0xFF) },
    firmware = null,
    coverage = null,
    descriptors = RecipientDescriptors.forStored(this),
    isMock = mock,
)

private fun StoredRecipient.fingerprintShort(): String {
    val bytes = pivPubkey ?: fido2CredentialId ?: passkeyCredentialId
    if (bytes == null) {
        val s = recoveryArmoredPubkey
        return if (s != null && s.length >= 16) s.takeLast(12) else "--"
    }
    return bytes.take(6).joinToString(":") { "%02x".format(it) }
}
