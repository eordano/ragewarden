package ragewarden.ragedroid.data

import androidx.tracing.trace
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.collections.immutable.ImmutableList
import kotlinx.collections.immutable.persistentListOf
import kotlinx.collections.immutable.toPersistentList
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import org.json.JSONObject
import ragewarden.ragedroid.R
import ragewarden.ragedroid.data.audit.AuditAction
import ragewarden.ragedroid.data.audit.AuditFeed
import ragewarden.ragedroid.identities.KotlinIdentity
import ragewarden.ragedroid.identities.NoUsableIdentityException
import ragewarden.ragedroid.identities.ScopedPqBatchIdentity
import ragewarden.ragedroid.identities.StanzaTags
import ragewarden.ragedroid.jni.RageNative
import ragewarden.ragedroid.model.RecipientKind
import ragewarden.ragedroid.model.VaultItem
import ragewarden.ragedroid.ui.uiString

@Singleton
class BitwardenVaultRepository @Inject constructor(
    private val sessionStore: SessionStore,
    private val recipientStore: RecipientStore,
    private val auditFeed: AuditFeed,
    private val rotationTracker: RotationTracker,
    private val historyStore: HistoryStore,
    private val recipientRegistry: RecipientRegistry,
    private val lockState: LockState,
    private val vaultCache: VaultCache,
    private val deviceIdentity: DeviceIdentity,
    private val kdfPins: KdfPinStore,
    private val offlineQueue: OfflineQueue,
    private val trustedKeys: TrustedKeys,
) {
    @Volatile
    private var sessionBlob: ByteArray? = sessionStore.load()

    init {
        rotationTracker.wrapSet = {
            collectActiveRecipients().map { WireJson.encodeToString(WireRecipientListSerializer, listOf(it)) }
        }
        lockState.addOnLockListener { lock() }
        if (lockState.isLocked) lock()
    }

    private data class CachedState(
        val snapshot: VaultSnapshot?,
        val visibleItems: ImmutableList<VaultItem>,
        val itemsById: Map<String, VaultItem>,
        val blobMap: CipherRageBlobMap,
        val syncBytes: ByteArray?,
    )

    private fun emptyCache() = CachedState(
        snapshot = null,
        visibleItems = persistentListOf(),
        itemsById = emptyMap(),
        blobMap = CipherRageBlobMap(emptyMap()),
        syncBytes = null,
    )

    @Volatile
    private var cached: CachedState = emptyCache()

    private data class DerivedCacheKey(
        val snapshot: VaultSnapshot?,
        val accountId: String,
        val recipientIds: List<String>,
        val trustVersion: Long,
    )

    @Volatile
    private var trustVersion: Long = 0L

    @Volatile
    private var cachedPendingKeys: Pair<DerivedCacheKey, List<PendingKey>>? = null

    @Volatile
    private var cachedNotOpenable: Pair<DerivedCacheKey, List<VaultItem>>? = null

    private fun clearDerivedCaches() {
        cachedPendingKeys = null
        cachedNotOpenable = null
    }

    private val syncScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val syncMutex = Mutex()

    private var inFlightSync: Deferred<Result<VaultSnapshot>>? = null

    fun hasSession(): Boolean = sessionBlob != null

    suspend fun register(
        server: String,
        email: String,
        password: String,
        name: String,
        kdfIterations: Int = DEFAULT_KDF_ITERATIONS,
    ): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            RageNative.register(server, email, password, name, kdfIterations)
            Unit
        }
    }

    suspend fun login(
        server: String,
        email: String,
        password: String,
        deviceName: String = DEFAULT_DEVICE_NAME,
        allowLegacyKdf: Boolean = false,
    ): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val first = try {
                RageNative.loginWithDevice(server, email, password, deviceName, deviceIdentity.id, kdfPins.get(server, email), allowLegacyKdf)
            } catch (e: RuntimeException) {
                throw LegacyKdfException.from(e) ?: e
            }
            val blob = if (allowLegacyKdf) {
                runCatching { RageNative.upgradeKdf(first, password, deviceName) }.getOrElse { first }
            } else {
                first
            }
            sessionBlob = blob
            sessionStore.save(SessionBlobs.strip(blob))
            SessionBlobs.kdfPin(blob)?.let { kdfPins.put(server, email, it) }
            auditFeed.record(AuditAction.Login, email, site = server)
        }
    }

    fun logout() {
        sessionStore.clear()
        vaultCache.clear()
        offlineQueue.clear()
        sessionBlob?.fill(0)
        sessionBlob = null
        cachedSessionMeta = null
        cached = emptyCache()
        clearDerivedCaches()
        runCatching { RageNative.clearSessionCache() }
    }

    val isUnlocked: Boolean get() = SessionBlobs.hasKeys(sessionBlob)

    @Synchronized
    fun lock() {
        val blob = sessionBlob ?: return
        if (SessionBlobs.hasKeys(blob)) {
            sessionBlob = SessionBlobs.strip(blob)
            blob.fill(0)
        }
        cachedSessionMeta = null
        cached = emptyCache()
        clearDerivedCaches()
        runCatching { RageNative.clearSessionCache() }
    }

    suspend fun unlockWithPassword(pw: String): Result<Boolean> = withContext(Dispatchers.IO) {
        val blob = sessionBlob ?: return@withContext Result.failure(NotSignedInException())
        runCatching {
            // Overlap encrypted VaultCache disk+Keystore read with 600k PBKDF2 derivation.
            val cacheDeferred = if (cached.syncBytes == null) {
                syncScope.async { runCatching { vaultCache.load() }.getOrNull() }
            } else {
                null
            }
            val offline = SessionBlobs.hasProtectedKey(blob)
            val unlocked = if (offline) {
                RageNative.unlockSession(SessionBlobs.strip(blob), pw).takeIf { it.isNotEmpty() }
            } else {
                reauthenticateOnline(blob, pw)
            } ?: run {
                cacheDeferred?.cancel()
                return@runCatching false
            }
            val preloadedRaw = cached.syncBytes ?: cacheDeferred?.await()
            installUnlocked(unlocked, preloadedRaw = preloadedRaw, persistStripped = !offline)
            true
        }
    }

    suspend fun unlockWithSessionBlob(unlocked: ByteArray): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            if (!SessionBlobs.hasKeys(unlocked)) throw UserFacingException { uiString(R.string.error_saved_unlock_without_keys) }
            installUnlocked(unlocked, preloadedRaw = null, persistStripped = false)
        }
    }

    fun unlockedSessionForWrapping(): ByteArray? = sessionBlob?.takeIf { SessionBlobs.hasKeys(it) }?.copyOf()

    private fun installUnlocked(
        unlocked: ByteArray,
        preloadedRaw: ByteArray? = null,
        persistStripped: Boolean = true,
    ) {
        sessionBlob = unlocked
        if (persistStripped) {
            sessionStore.save(SessionBlobs.strip(unlocked))
        }
        val raw = preloadedRaw ?: cached.syncBytes ?: vaultCache.load()
        if (raw != null) runCatching { decodeRaw(unlocked, raw) }
    }

    private fun reauthenticateOnline(blob: ByteArray, pw: String): ByteArray? {
        val server = SessionBlobs.field(blob, "apiUrl").ifEmpty { SessionBlobs.field(blob, "identityUrl") }
        val mail = SessionBlobs.field(blob, "email")
        if (server.isEmpty() || mail.isEmpty()) throw UserFacingException { uiString(R.string.error_sign_in_incomplete) }
        val device = SessionBlobs.field(blob, "deviceId").ifEmpty { deviceIdentity.id }
        return try {
            RageNative.loginWithDevice(server, mail, pw, DEFAULT_DEVICE_NAME, device, SessionBlobs.kdfPin(blob), false)
        } catch (e: RuntimeException) {
            if (isRejectedCredential(e)) null else throw e
        }
    }

    suspend fun sync(): Result<VaultSnapshot> {
        val deferred = syncMutex.withLock {
            inFlightSync ?: syncScope.async { syncImpl() }.also { inFlightSync = it }
        }
        return try {
            deferred.await()
        } finally {
            syncMutex.withLock {
                if (inFlightSync === deferred) inFlightSync = null
            }
        }
    }

    private fun syncImpl(): Result<VaultSnapshot> {
        val blob = sessionBlob ?: return Result.failure(NotSignedInException())
        return runCatching {
            if (offlineQueue.hasPending()) {
                if (!SessionBlobs.hasKeys(blob)) throw VaultLockedException()
                if (!replayPending()) throw OfflineException()
            }
            val raw = trace("ragewarden.fetchVault") { withFreshToken { RageNative.fetchVaultRaw(it) } }
            val current = cached
            if (current.snapshot != null && current.syncBytes?.contentEquals(raw) == true) {
                return@runCatching current.snapshot
            }
            syncScope.launch { runCatching { vaultCache.save(raw) } }
            if (!SessionBlobs.hasKeys(blob)) throw VaultLockedException()
            decodeRaw(blob, raw)
        }
    }

    private fun <T> withFreshToken(call: (ByteArray) -> T): T {
        val blob = sessionBlob ?: throw NotSignedInException()
        return try {
            call(blob)
        } catch (e: RuntimeException) {
            if (!isUnauthorized(e)) throw e
            val refreshed = try {
                RageNative.refreshSession(blob)
            } catch (r: RuntimeException) {
                throw SessionExpiredException(r)
            }
            sessionBlob = refreshed
            sessionStore.save(SessionBlobs.strip(refreshed))
            call(refreshed)
        }
    }

    fun restoreFromCache(): Boolean {
        val blob = sessionBlob?.takeIf { SessionBlobs.hasKeys(it) } ?: return false
        if (cached.snapshot != null) return true
        val raw = vaultCache.load() ?: return false
        return runCatching { decodeRaw(blob, raw) }.isSuccess
    }

    private fun decodeRaw(blob: ByteArray, raw: ByteArray): VaultSnapshot =
        trace("ragewarden.parseSnapshot") {
            val decrypted = RageNative.decryptVault(blob, raw)
            val parsed = VaultSnapshot.parseFull(decrypted)
            cached = CachedState(
                snapshot = parsed.snapshot,
                visibleItems = parsed.visibleItems,
                itemsById = parsed.itemsById,
                blobMap = parsed.blobMap,
                syncBytes = raw,
            )
            clearDerivedCaches()
            parsed.snapshot
        }

    /**
     * Patches a single server-returned raw `Cipher` JSON directly into [cached]
     * without re-fetching or re-decrypting the full vault. Falls back to [sync]
     * when no snapshot is loaded yet.
     */
    private fun patchCachedCipher(blob: ByteArray, savedCipherJson: ByteArray): VaultItem? {
        val current = cached
        val snap = current.snapshot ?: return null
        val folderId = runCatching {
            val o = JSONObject(String(savedCipherJson, Charsets.UTF_8))
            o.optString("folderId").ifEmpty { o.optString("FolderId") }.ifEmpty { null }
        }.getOrNull()
        val folderName = folderId?.let { fid -> snap.folders.firstOrNull { it.id == fid }?.name }
        val dtoBytes = RageNative.shapeCipher(blob, savedCipherJson, folderName)
        val (item, rageBlob) = VaultSnapshot.parseSingleItem(dtoBytes)
        val newAll = ArrayList<VaultItem>(snap.items.size + 1)
        var replaced = false
        for (existing in snap.items) {
            if (existing.id == item.id) {
                newAll.add(item)
                replaced = true
            } else {
                newAll.add(existing)
            }
        }
        if (!replaced) newAll.add(item)
        val newVisible = newAll.filterNot { VaultMetaNames.isMeta(it.name) }.toPersistentList()
        val newById = HashMap<String, VaultItem>(current.itemsById.size + 1)
        newById.putAll(current.itemsById)
        newById[item.id] = item
        val newBlobs = HashMap<String, String>(current.blobMap.byItemId.size + 1)
        newBlobs.putAll(current.blobMap.byItemId)
        if (item.rage && !rageBlob.isNullOrBlank()) {
            newBlobs[item.id] = rageBlob
        } else {
            newBlobs.remove(item.id)
        }
        cached = CachedState(
            snapshot = VaultSnapshot(newAll.toPersistentList(), snap.folders),
            visibleItems = newVisible,
            itemsById = newById,
            blobMap = CipherRageBlobMap(newBlobs),
            syncBytes = current.syncBytes,
        )
        clearDerivedCaches()
        return item
    }

    /**
     * Optimistically replaces [item] in [cached] before the network roundtrip
     * and returns the previous [CachedState] so any error or revision conflict
     * can roll back cleanly.
     */
    private fun applyOptimisticItem(item: VaultItem): CachedState {
        val prev = cached
        val snap = prev.snapshot ?: return prev
        val newAll = snap.items.map { if (it.id == item.id) item else it }.toPersistentList()
        val newVisible = prev.visibleItems.map { if (it.id == item.id) item else it }.toPersistentList()
        val newById = HashMap<String, VaultItem>(prev.itemsById.size + 1)
        newById.putAll(prev.itemsById)
        newById[item.id] = item
        cached = prev.copy(
            snapshot = snap.copy(items = newAll),
            visibleItems = newVisible,
            itemsById = newById,
        )
        clearDerivedCaches()
        return prev
    }

    private fun applyOptimisticRemove(itemId: String): CachedState {
        val prev = cached
        val snap = prev.snapshot ?: return prev
        cached = prev.copy(
            snapshot = snap.copy(items = snap.items.filterNot { it.id == itemId }.toPersistentList()),
            visibleItems = prev.visibleItems.filterNot { it.id == itemId }.toPersistentList(),
            itemsById = prev.itemsById - itemId,
            blobMap = CipherRageBlobMap(prev.blobMap.byItemId - itemId),
            syncBytes = null,
        )
        clearDerivedCaches()
        return prev
    }

    private fun rollbackCache(prev: CachedState) {
        cached = prev
        clearDerivedCaches()
    }

    /** The user's items: everything ragewarden keeps in the vault as machinery is hidden. */
    fun snapshot(): ImmutableList<VaultItem> = cached.visibleItems

    internal fun snapshotIncludingMeta(): ImmutableList<VaultItem> =
        cached.snapshot?.items ?: persistentListOf()

    fun snapshotWithRegistryMarker(): ImmutableList<VaultItem> = snapshotIncludingMeta()

    fun get(id: String): VaultItem? = cached.itemsById[id]

    suspend fun decrypt(
        itemId: String,
        identities: List<KotlinIdentity>,
        use: AuditAction? = AuditAction.Reveal,
        field: String = "",
    ): Result<ByteArray> =
        withContext(Dispatchers.IO) {
            val name = get(itemId)?.name ?: itemId
            runCatching {
                val state = cached
                val item = state.itemsById[itemId]
                    ?: throw UserFacingException { uiString(R.string.error_item_gone) }
                val wanted = ItemFields.canonical(item.kind, field)
                val plaintext = if (field != ItemFields.WHOLE_PAYLOAD && !ItemFields.needsTap(item, field)) {
                    val outer = ItemFields.outerValue(item, field)
                        ?: if (wanted == "password") "" else throw UserFacingException { uiString(R.string.error_item_has_no_field, item.name, ItemFields.label(wanted).lowercase()) }
                    outer.toByteArray(Charsets.UTF_8)
                } else {
                    val armored = state.blobMap.byItemId[itemId]
                        ?: throw UserFacingException { uiString(R.string.error_item_not_on_device) }
                    if (identities.isEmpty()) throw NoUsableIdentityException(emptyList(), uiString(R.string.no_key_on_this_device_can))
                    val payload = decryptTyped(armored, identities)
                    try {
                        maybeRotateInBackground(item, payload.copyOf())
                        if (field == ItemFields.WHOLE_PAYLOAD) {
                            payload.copyOf()
                        } else {
                            RageNative.protectedField(ItemFields.cipherType(item.kind), payload, field)
                        }
                    } finally {
                        payload.fill(0)
                    }
                }
                if (use != null) {
                    val itemName = item.name
                    val itemSite = item.site.takeIf { it.isNotBlank() }
                    syncScope.launch { runCatching { auditFeed.record(use, itemName, site = itemSite) } }
                }
                plaintext
            }.onFailure { e ->
                val result = if (e is ragewarden.ragedroid.identities.HardwareTapCancelledException) {
                    ragewarden.ragedroid.data.audit.AuditResult.Declined
                } else {
                    ragewarden.ragedroid.data.audit.AuditResult.Failed
                }
                val reason = e.message
                syncScope.launch {
                    runCatching {
                        auditFeed.record(
                            action = use ?: AuditAction.Reveal,
                            item = name,
                            reason = reason,
                            result = result,
                        )
                    }
                }
            }
        }

    /**
     * Protected items still wrapped to a recipient set that has since changed
     * (a revoke, a key added here or by another device): what [rewrap] renews.
     */
    fun staleProtectedItems(): List<VaultItem> =
        if (!rotationTracker.isStale(accountId)) {
            emptyList()
        } else {
            val done = rotationTracker.rotatedItemIds(accountId)
            snapshot().filter { it.rage && it.id !in done }
        }

    /**
     * Opens [itemId]'s whole payload with [identities] and writes it back to
     * the current recipients, unchanged -- the bulk form of the rotation a
     * reveal does in the background. Once every stale item is done the vault
     * is marked fresh.
     */
    suspend fun rewrap(itemId: String, identities: List<KotlinIdentity>): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val item = get(itemId) ?: throw UserFacingException { uiString(R.string.error_item_gone) }
            val armored = cached.blobMap.byItemId[itemId] ?: throw UserFacingException { uiString(R.string.error_item_not_on_device) }
            if (identities.isEmpty()) throw NoUsableIdentityException(emptyList(), uiString(R.string.no_key_on_this_device_can))
            val payload = decryptTyped(armored, identities)
            try {
                update(item, payload).getOrThrow()
            } finally {
                payload.fill(0)
            }
            val rotated = rotationTracker.markItemRotated(accountId, item.id)
            val rageTotal = cached.snapshot?.items?.count { it.rage } ?: 0
            if (rageTotal > 0 && rotated.size >= rageTotal) rotationTracker.markFresh(accountId)
            Unit
        }
    }

    private fun maybeRotateInBackground(item: VaultItem, payload: ByteArray) {
        syncScope.launch {
            try {
                if (!rotationTracker.isStale(accountId) || item.id in rotationTracker.rotatedItemIds(accountId)) {
                    return@launch
                }
                // A background re-wrap must not ask for a passkey tap nobody expects.
                // (update() also refuses one that would drop a recipient.)
                val needsTap = runCatching {
                    collectActiveRecipients().any { it is WireRecipient.Fido2HmacSecret || it is WireRecipient.PasskeyPrf }
                }.getOrDefault(true)
                if (needsTap) return@launch
                runCatching {
                    update(item, payload).getOrThrow()
                    val rotated = rotationTracker.markItemRotated(accountId, item.id)
                    val rageTotal = cached.snapshot?.items?.count { it.rage } ?: 0
                    if (rageTotal > 0 && rotated.size >= rageTotal) {
                        rotationTracker.markFresh(accountId)
                        auditFeed.record(
                            action = AuditAction.Rotate,
                            item = "Recipient set",
                            reason = "All items rotated to current recipients",
                        )
                    }
                }
            } finally {
                payload.fill(0)
            }
        }
    }

    suspend fun create(
        item: VaultItem,
        plaintext: ByteArray?,
    ): Result<VaultItem> = withContext(Dispatchers.IO) {
        val blob = sessionBlob ?: return@withContext Result.failure(NotSignedInException())
        runCatching {
            val armored = if (item.rage) {
                String(encryptForActiveRecipients(plaintext ?: throw UserFacingException { uiString(R.string.error_protected_needs_secret) }), Charsets.UTF_8)
            } else {
                null
            }
            val plain = plaintext?.takeIf { !item.rage }?.let { String(it, Charsets.UTF_8) }
            val draft = CipherWrites.draft(
                item,
                plainPassword = plain.takeIf { item.kind == ragewarden.ragedroid.model.VaultItemKind.Login },
                plainNotes = plain.takeIf { item.kind == ragewarden.ragedroid.model.VaultItemKind.Note },
            )
            val cipherIn = RageNative.buildCipher(blob, draft, armored)
            val queued = writeOrQueue("create", createOp(cipherIn)) { RageNative.createCipher(it, cipherIn) }
            if (queued == null) sync().getOrThrow()
            val saved = get(item.id) ?: item
            auditFeed.record(AuditAction.Set, saved.name, site = saved.site.takeIf { it.isNotBlank() })
            historyStore.recordCreated(accountId, saved.id, deviceLabel())
            saved
        }
    }

    /**
     * A card, identity, SSH key or login. [secrets] are sealed together into
     * the rage blob (core's v2 field map, or v1 for the primary field alone)
     * and kept out of the Type-2 layer; [block] holds the rest of a typed
     * item's fields, and a login's other fields come from [item].
     */
    suspend fun createTyped(
        item: VaultItem,
        block: Map<String, String>,
        secrets: Map<String, String>,
    ): Result<VaultItem> = withContext(Dispatchers.IO) {
        val blob = sessionBlob ?: return@withContext Result.failure(NotSignedInException())
        runCatching {
            val sealed = secrets.filterValues { it.isNotEmpty() }
            val armored = if (sealed.isEmpty()) null else seal(item, sealed.mapValues { it.value.toByteArray(Charsets.UTF_8) })
            val draft = if (item.kind == ragewarden.ragedroid.model.VaultItemKind.Login) {
                CipherWrites.loginDraft(item, sealed.keys)
            } else {
                CipherWrites.typedDraft(item, block, sealed.keys)
            }
            val cipherIn = RageNative.buildCipher(blob, draft, armored)
            val queued = writeOrQueue("create", createOp(cipherIn)) { RageNative.createCipher(it, cipherIn) }
            if (queued == null) sync().getOrThrow()
            val saved = snapshot().firstOrNull { it.name == item.name && it.kind == item.kind } ?: item
            auditFeed.record(AuditAction.Set, saved.name)
            historyStore.recordCreated(accountId, saved.id, deviceLabel())
            saved
        }
    }

    suspend fun update(
        item: VaultItem,
        plaintext: ByteArray?,
    ): Result<VaultItem> = withContext(Dispatchers.IO) {
        val blob = sessionBlob ?: return@withContext Result.failure(NotSignedInException())
        runCatching {
            val armored = plaintext?.let { String(encryptForActiveRecipients(it), Charsets.UTF_8) }
            val current = get(item.id)
            val priorBlob = cached.blobMap.byItemId[item.id]
            if (armored != null && priorBlob != null) {
                val lost = lostRecipients(priorBlob, armored)
                if (lost.isNotEmpty()) throw WouldDropRecipientsException(item.name, lost)
            }
            val meta = JSONObject()
            if (current != null && current.name != item.name) meta.put("name", item.name)
            if (current != null && current.folderId != item.folderId) {
                if (item.folderId == null) meta.put("clearFolder", true) else meta.put("folderId", item.folderId)
            }
            // The value being replaced goes to the shared history first, as an
            // edit's does: a re-wrap must not be the one write that loses it.
            if (armored != null && priorBlob != null && armored != priorBlob) {
                recordHistoryNow(historyOf(current ?: item, priorBlob, deleted = false))
            }
            val savedJson = conflictChecked {
                withFreshToken {
                    RageNative.updateCipherPreserving(it, item.id, armored, meta.toString().toByteArray(Charsets.UTF_8), (current ?: item).revision)
                }
            }
            val saved = patchCachedCipher(sessionBlob ?: blob, savedJson)
                ?: run { sync().getOrThrow(); get(item.id) ?: item }
            val label = deviceLabel()
            val acct = accountId
            val isRotate = plaintext != null
            syncScope.launch {
                runCatching {
                    if (isRotate) {
                        auditFeed.record(AuditAction.Rotate, saved.name, site = saved.site.takeIf { it.isNotBlank() })
                        historyStore.recordRotated(acct, saved.id, label)
                    } else {
                        historyStore.recordModified(
                            accountId = acct,
                            itemId = saved.id,
                            deviceLabel = label,
                            changes = listOf(ragewarden.ragedroid.ui.screens.HistoryChange("Metadata", diff = "updated")),
                        )
                    }
                }
            }
            saved
        }
    }

    suspend fun edit(item: VaultItem, edit: ItemEdit): Result<VaultItem> = withContext(Dispatchers.IO) {
        val blob = sessionBlob ?: return@withContext Result.failure(NotSignedInException())
        runCatching {
            val secret = edit.newSecret
            val currentBlob = cached.blobMap.byItemId[item.id]
            val plainPassword = secret?.takeIf { !item.rage && item.kind == ragewarden.ragedroid.model.VaultItemKind.Login }
                ?.let { String(it, Charsets.UTF_8) }
            val (armored, protectedNames) = when {
                edit.migrateToSsh != null -> {
                    if (!item.rage || item.kind != ragewarden.ragedroid.model.VaultItemKind.Note) throw UserFacingException { uiString(R.string.error_only_protected_note_to_ssh) }
                    (currentBlob ?: throw UserFacingException { uiString(R.string.error_item_not_on_device) }) to listOf("privateKey")
                }
                item.rage && (secret != null || !edit.secretChanges.isNullOrEmpty()) -> resealed(item, edit)
                else -> null to null
            }
            if (armored != null && currentBlob != null && armored != currentBlob && !edit.allowDrop) {
                val lost = lostRecipients(currentBlob, armored)
                if (lost.isNotEmpty()) throw WouldDropRecipientsException(item.name, lost)
            }
            val prior = if (armored != null && armored != currentBlob && currentBlob != null) historyOf(item, currentBlob, deleted = false) else null
            val editJson = CipherWrites.edit(item, edit, plainPassword, protectedNames)
            val revision = (get(item.id) ?: item).revision
            val op = JSONObject()
                .put("op", "updatePreserving")
                .put("id", item.id)
                .put("armored", armored ?: JSONObject.NULL)
                .put("edit", JSONObject(String(editJson, Charsets.UTF_8)))
                .put("expectedRevision", revision ?: JSONObject.NULL)
            var savedJson: ByteArray? = null
            val prevState = if (armored == null) {
                val base = get(item.id) ?: item
                val optFolderId = if (edit.clearFolder) null else (edit.folderId ?: base.folderId)
                val optFolder = optFolderId?.let { fid -> cached.snapshot?.folders?.firstOrNull { it.id == fid }?.name }
                    ?: if (edit.clearFolder) ragewarden.ragedroid.model.NO_FOLDER else base.folder
                applyOptimisticItem(
                    base.copy(
                        name = edit.name ?: base.name,
                        username = edit.username ?: base.username,
                        site = edit.site ?: base.site,
                        notes = edit.notes ?: base.notes,
                        totpSeed = edit.totp ?: base.totpSeed,
                        folderId = optFolderId,
                        folder = optFolder,
                    ),
                )
            } else {
                null
            }
            val queued = try {
                conflictChecked {
                    writeOrQueue("edit", op, prior) {
                        savedJson = RageNative.updateCipherPreserving(it, item.id, armored, editJson, revision)
                    }
                }
            } catch (t: Throwable) {
                if (prevState != null && t !is ItemChangedElsewhereException) rollbackCache(prevState)
                throw t
            }
            val saved = if (queued == null) {
                savedJson?.let { patchCachedCipher(sessionBlob ?: blob, it) }
                    ?: run { sync().getOrThrow(); get(item.id) ?: item }
            } else {
                get(item.id) ?: item
            }
            val label = deviceLabel()
            val acct = accountId
            val detailKind = if (secret != null) "Secret" else "Details"
            syncScope.launch {
                runCatching {
                    auditFeed.record(AuditAction.Update, saved.name, site = saved.site.takeIf { it.isNotBlank() })
                    historyStore.recordModified(
                        accountId = acct,
                        itemId = saved.id,
                        deviceLabel = label,
                        changes = listOf(ragewarden.ragedroid.ui.screens.HistoryChange(detailKind, diff = "updated")),
                    )
                }
            }
            saved
        }
    }

    /**
     * The item's payload with [ItemEdit.newSecret] (its primary field) and
     * [ItemEdit.secretChanges] applied, sealed and wrapped again. Fields that
     * do not change are read out of [ItemEdit.currentPayload], so changing one
     * protected field never drops the others.
     */
    /** decryptWithIdentities, rethrowing the typed hardware failure an identity recorded. */
    private fun decryptTyped(armored: String, identities: List<KotlinIdentity>): ByteArray {
        ragewarden.ragedroid.identities.HardwareFailures.clear()
        return try {
            RageNative.decryptWithIdentities(armored.toByteArray(Charsets.UTF_8), identities.toTypedArray())
        } catch (e: RuntimeException) {
            throw ragewarden.ragedroid.identities.HardwareFailures.rethrowable(e)
        }
    }

    private suspend fun resealed(item: VaultItem, edit: ItemEdit): Pair<String, List<String>> {
        val type = ItemFields.cipherType(item.kind)
        val changes = LinkedHashMap<String, ByteArray>()
        edit.newSecret?.let { changes[ItemFields.primary(item.kind)] = it.copyOf() }
        edit.secretChanges?.forEach { (k, v) -> changes[ItemFields.canonical(item.kind, k)] = v.toByteArray(Charsets.UTF_8) }
        val merged = LinkedHashMap<String, ByteArray>()
        try {
            val kept = ItemFields.protectedFields(item).filter { it !in changes }
            if (kept.isNotEmpty()) {
                val whole = edit.currentPayload
                    ?: throw UserFacingException { uiString(R.string.error_open_item_first, item.name) }
                kept.forEach { f -> merged[f] = RageNative.protectedField(type, whole, f) }
            }
            changes.filterValues { it.isNotEmpty() }.forEach { (k, v) -> merged[k] = v }
            if (merged.isEmpty()) throw UserFacingException { uiString(R.string.error_nothing_left_to_protect, item.name) }
            return seal(item, merged) to merged.keys.toList()
        } finally {
            changes.values.forEach { it.fill(0) }
            merged.values.forEach { it.fill(0) }
        }
    }

    /** Seals [fields] for [item]'s type and wraps the payload; every buffer is zeroed here. */
    private suspend fun seal(item: VaultItem, fields: Map<String, ByteArray>): String {
        val json = SecretText.fieldsJson(fields)
        val payload = try {
            RageNative.sealProtectedFields(ItemFields.cipherType(item.kind), json)
        } finally {
            json.fill(0)
        }
        return try {
            String(encryptForActiveRecipients(payload), Charsets.UTF_8)
        } finally {
            payload.fill(0)
        }
    }

    /**
     * Appends the item's current payload to the account's shared history
     * document before it is replaced or deleted. A failure stops the write:
     * replacing a value whose prior version could not be kept would lose it.
     */
    private fun historyOf(item: VaultItem, priorArmored: String, deleted: Boolean): JSONObject =
        JSONObject()
            .put("cipherId", item.id)
            .put("prior", priorArmored)
            .put("summary", org.json.JSONArray(item.recipients).toString())
            .put("deleted", deleted)

    private fun recordHistoryNow(h: JSONObject) {
        val summary = h.optString("summary", "[]").toByteArray(Charsets.UTF_8)
        withFreshToken { RageNative.historyRecord(it, h.getString("cipherId"), h.getString("prior"), summary, h.optBoolean("deleted")) }
    }

    private fun createOp(cipherIn: ByteArray): JSONObject =
        JSONObject().put("op", "create").put("cipherIn", JSONObject(String(cipherIn, Charsets.UTF_8)))

    private val queueLock = Any()

    /**
     * Sends a write when the server answers. Without a network (or while
     * earlier offline changes still wait, so order is kept) [op] runs against
     * the saved copy instead and its sealed requests join [offlineQueue].
     * [history] is the item's prior payload, recorded before the write; a
     * write whose history entry cannot be recorded is not sent.
     *
     * Returns null when the write reached the server, else the queued requests.
     */
    private fun writeOrQueue(
        kind: String,
        op: JSONObject,
        history: JSONObject? = null,
        online: (ByteArray) -> Unit,
    ): org.json.JSONArray? = synchronized(queueLock) {
        if (offlineQueue.hasPending()) replayPending()
        var historyLeft = history
        if (!offlineQueue.hasPending()) {
            try {
                history?.let { recordHistoryNow(it) }
                historyLeft = null
                withFreshToken(online)
                return@synchronized null
            } catch (e: RuntimeException) {
                if (!isOffline(e)) throw e
            }
        }
        queueLocally(kind, op, historyLeft)
    }

    private fun queueLocally(kind: String, op: JSONObject, history: JSONObject?): org.json.JSONArray {
        val blob = sessionBlob?.takeIf { SessionBlobs.hasKeys(it) } ?: throw VaultLockedException()
        val saved = cached.syncBytes ?: vaultCache.load()
            ?: throw UserFacingException { uiString(R.string.offline_no_saved_copy) }
        val out = RageNative.offlineWrite(blob, saved, op.toString().toByteArray(Charsets.UTF_8))
        val nl = out.indexOf('\n'.code.toByte())
        val requests = org.json.JSONArray(String(out, 0, nl, Charsets.UTF_8))
        val patched = out.copyOfRange(nl + 1, out.size)
        offlineQueue.append(history, requests, kind)
        runCatching { vaultCache.save(patched) }
        decodeRaw(blob, patched)
        return requests
    }

    /**
     * Sends the changes made offline, oldest first. One whose item changed or
     * went away elsewhere is set aside, never sent over the other device's
     * edit. Returns true when nothing is left waiting.
     */
    private fun replayPending(): Boolean = synchronized(queueLock) {
        while (true) {
            val next = offlineQueue.pending().firstOrNull() ?: return@synchronized true
            try {
                if (next.optString("kind") == "history") {
                    recordHistoryNow(next)
                    offlineQueue.sent()
                } else {
                    val req = next.getJSONObject("req")
                    val body = withFreshToken { RageNative.replayQueued(it, req.toString().toByteArray(Charsets.UTF_8)) }
                    val offlineId = req.optString("offlineId")
                    val serverId = if (offlineId.isEmpty()) {
                        ""
                    } else {
                        runCatching { JSONObject(String(body, Charsets.UTF_8)).let { o -> o.optString("id").ifEmpty { o.optString("Id") } } }.getOrDefault("")
                    }
                    offlineQueue.sent(if (serverId.isNotEmpty()) mapOf(offlineId to serverId) else emptyMap())
                }
            } catch (e: UserFacingException) {
                throw e
            } catch (e: RuntimeException) {
                if (isOffline(e)) return@synchronized false
                val msg = e.message.orEmpty()
                offlineQueue.setAside(if ("conflict:" in msg) "conflict" else msg.take(200))
            }
        }
        @Suppress("UNREACHABLE_CODE")
        true
    }

    /** Changes made offline that wait for the network, and ones set aside because their item changed elsewhere. */
    data class OfflineStatus(val waiting: Int, val conflicts: Int)

    fun offlineStatus(): OfflineStatus =
        OfflineStatus(
            waiting = offlineQueue.waitingCount(),
            conflicts = offlineQueue.conflictCount(),
        )

    fun dismissOfflineConflicts() = offlineQueue.dismissConflicts()

    suspend fun history(itemId: String): Result<List<SharedHistoryEntry>> = withContext(Dispatchers.IO) {
        runCatching {
            val raw = withFreshToken { RageNative.historyLoad(it, itemId) }
            SharedHistoryEntry.parse(raw)
        }
    }

    suspend fun moveToFolder(itemId: String, folderId: String?): Result<Unit> = withContext(Dispatchers.IO) {
        val blob = sessionBlob ?: return@withContext Result.failure(NotSignedInException())
        runCatching {
            val op = JSONObject().put("op", "setFolder").put("id", itemId).put("folderId", folderId ?: JSONObject.NULL)
            val prevState = get(itemId)?.let { cur ->
                val folderName = folderId?.let { fid -> cached.snapshot?.folders?.firstOrNull { it.id == fid }?.name }
                    ?: ragewarden.ragedroid.model.NO_FOLDER
                applyOptimisticItem(cur.copy(folderId = folderId, folder = folderName))
            }
            var savedJson: ByteArray? = null
            val queued = try {
                writeOrQueue("move", op) { savedJson = RageNative.setFolder(it, itemId, folderId) }
            } catch (t: Throwable) {
                if (prevState != null) rollbackCache(prevState)
                throw t
            }
            if (queued == null) {
                val patched = savedJson?.let { patchCachedCipher(sessionBlob ?: blob, it) }
                if (patched == null) sync().getOrThrow()
            }
            Unit
        }
    }

    private fun deviceLabel(): String {
        val model = android.os.Build.MODEL ?: "this device"
        val backing = if (recipientStore.forAccount(accountId).any { it.kind == ragewarden.ragedroid.model.RecipientKind.DevicePq }) {
            "Device key"
        } else {
            "this device"
        }
        return "$model · $backing"
    }

    /**
     * Publish this device's recipients into the one shared registry cipher.
     *
     * Read-modify-WRITE, and the read is a fresh [sync], not the cache. This
     * used to build its payload from `cached.snapshot` and sync only *after*
     * the write, which broke in two ways that were both reproduced against a
     * live server:
     *
     *  - Cold cache. The ordinary first-run path -- FirstRunScreen's
     *    login() -> Enroll -> persistRecipient() -> here -- never syncs in
     *    between, so `remoteEntries` was empty AND `markerCipherId` was null.
     *    That took the `createCipher` branch and left a SECOND
     *    `__ragedroid_recipients_v1__` cipher on the server holding only this
     *    phone's key. `core::registry::find_marker_cipher` then takes whichever
     *    the server returns first, so the browser's own Software and passkey
     *    entries vanished from every client's view: it could no longer decrypt
     *    what it had written, and unpublishing its entry became a no-op against
     *    the marker nobody was reading.
     *  - Stale-but-nonempty cache. Same write, quieter: any entry another
     *    client published since the last sync is simply not in the payload and
     *    is dropped.
     *
     * Both are the same rule -- never write a registry you did not just read --
     * and [RecipientRegistry.readEntries] enforces the rest of it by refusing
     * to build on a registry that is duplicated or unparseable instead of
     * replacing it.
     */
    suspend fun pushRecipientRegistry(): Result<Unit> = withContext(Dispatchers.IO) {
        if (sessionBlob == null) return@withContext Result.failure(NotSignedInException())
        runCatching {
            sync().getOrThrow()
            // Mock recipients never leave the device. A previous audit found
            // simulated hardware published to the cross-device registry as a
            // genuine YubiKey entry, where every other device would then wrap
            // real secrets to a key that does not exist. This filter is
            // unconditional -- it does not consult MockHardware.enabled(), because
            // a debug build must not be able to poison a shared registry either.
            val own = ownWireEntries()
            val op = JSONObject().put("publish", org.json.JSONArray(encodeEntries(own)))
            val out = registryWrite(op)
            // A key the account revoked is not published again: this phone
            // forgets it instead of bringing it back at every unlock.
            val refused = out.optJSONArray("refused") ?: org.json.JSONArray()
            for (k in 0 until refused.length()) {
                val id = refused.getString(k)
                runCatching { recipientStore.remove(accountId, id) }
                auditFeed.record(AuditAction.RemoveRecipient, id, reason = "revoked on another device; forgotten here")
            }
            if (out.optBoolean("changed")) sync().getOrThrow()
            Unit
        }
    }

    /** Runs one registry change through core's revision-checked read-modify-write. */
    private fun registryWrite(op: JSONObject): JSONObject {
        val bytes = withFreshToken { RageNative.registryUpdate(it, cached.syncBytes, op.toString().toByteArray(Charsets.UTF_8)) }
        return JSONObject(String(bytes, Charsets.UTF_8))
    }

    private fun ownWireEntries(): List<RecipientRegistry.WireEntry> {
        val label = deviceLabel()
        return with(RecipientPolicy) { recipientStore.forAccount(accountId).filterNot { it.mock }.map { it.toPolicyWire(label) } }
    }

    private fun encodeEntries(entries: List<RecipientRegistry.WireEntry>): String =
        REGISTRY_JSON.encodeToString(
            kotlinx.serialization.builtins.ListSerializer(RecipientRegistry.WireEntry.serializer()),
            entries,
        )

    /** A key on the account this phone does not encrypt to until its user approves it. */
    data class PendingKey(
        val id: String,
        val kind: String,
        val displayName: String,
        val deviceLabel: String,
        val createdAt: Long,
        val fingerprint: String,
    ) {
        /** The first 20 hex digits in groups of four, as `core::trust::short_fingerprint`. */
        val shortFingerprint: String get() = fingerprint.take(20).chunked(4).joinToString(" ")

        /** Deterministic 8-hex visual match code (`XXXX · XXXX`), matching `core::pairing::short_sas_for`. */
        val shortSas: String get() = ragewarden.ragedroid.identities.HybridPqUtil.shortSas(id, fingerprint)
    }

    private class Review(
        val trusted: List<RecipientRegistry.WireEntry>,
        val pending: List<PendingKey>,
        val docJson: ByteArray,
    )

    /**
     * The registry document: read from its cipher when [fresh] and the server
     * answers (a write must not pick recipients from an old copy), else from
     * the saved copy. Two registries, or one that does not read, fail.
     */
    private fun registryDocJson(fresh: Boolean): ByteArray {
        val markers = recipientRegistry.markerItems(snapshotIncludingMeta())
        if (markers.size > 1) throw DuplicateRegistryMarkerException(markers.size)
        val marker = markers.firstOrNull() ?: return ByteArray(0)
        if (fresh) {
            try {
                return withFreshToken { RageNative.registryFetch(it, marker.id) }
            } catch (e: RuntimeException) {
                if (!isOffline(e)) throw e
            }
        }
        val notes = marker.notes ?: throw RegistryUnreadableException("the registry cipher has no notes field")
        return notes.toByteArray(Charsets.UTF_8)
    }

    /** `core::trust::review` against this phone's stored trust; the updated trust is saved. */
    private fun review(fresh: Boolean): Review {
        val doc = registryDocJson(fresh)
        val ownDoc = """{"entries":${encodeEntries(ownWireEntries())}}""".toByteArray(Charsets.UTF_8)
        val out = JSONObject(String(RageNative.registryReview(doc, ownDoc, trustedKeys.state(accountId)), Charsets.UTF_8))
        trustedKeys.save(accountId, out.getJSONObject("state"))
        val trusted = REGISTRY_JSON.decodeFromString(
            kotlinx.serialization.builtins.ListSerializer(RecipientRegistry.WireEntry.serializer()),
            out.getJSONArray("trusted").toString(),
        )
        val p = out.getJSONArray("pending")
        val pending = (0 until p.length()).map { k ->
            val o = p.getJSONObject(k)
            PendingKey(
                id = o.getString("id"),
                kind = o.getString("kind"),
                displayName = o.optString("displayName"),
                deviceLabel = o.optString("deviceLabel"),
                createdAt = o.optLong("createdAt"),
                fingerprint = o.getString("fingerprint"),
            )
        }
        return Review(trusted, pending, doc)
    }

    private fun derivedKey(): DerivedCacheKey {
        val acct = accountId
        val ids = if (acct.isBlank()) emptyList() else recipientStore.forAccount(acct).map { it.id }
        return DerivedCacheKey(cached.snapshot, acct, ids, trustVersion)
    }

    /** Keys added to the account that this phone has not approved; never encrypted to. */
    fun pendingKeys(): List<PendingKey> {
        if (accountId.isBlank()) return emptyList()
        val key = derivedKey()
        cachedPendingKeys?.let { (k, v) -> if (k == key) return v }
        val computed = runCatching { review(fresh = false).pending }.getOrDefault(emptyList())
        cachedPendingKeys = key to computed
        return computed
    }

    /** Trusts [key] on this phone: new and re-wrapped items include it from now on. */
    suspend fun approveKey(key: PendingKey) {
        trustedKeys.approve(accountId, key.fingerprint)
        trustVersion += 1L
        clearDerivedCaches()
        auditFeed.record(AuditAction.EnrollIdentity, "${key.displayName} · ${key.deviceLabel}", reason = "approved on this phone (${key.shortFingerprint})")
    }

    /** "Not mine": revokes [key] for the whole account. */
    suspend fun rejectKey(key: PendingKey): Result<Unit> = unpublishRecipient(key.id)

    /** Result of 1-tap Pair & Sync. */
    data class PairingSyncResult(
        val total: Int,
        val synced: Int,
        val skippedUnreadable: Int,
        val failed: List<String>,
        val ackPublished: Boolean = false,
    )

    /** This phone's own pairing QR info for the Show QR tab. */
    data class LocalPairingInfo(
        val entryId: String,
        val displayName: String,
        val deviceLabel: String,
        val kind: RecipientKind,
        val fingerprint: String,
        val shortSas: String,
        val pairingUri: String,
        val qrPairingUri: String = pairingUri,
        val nonce: String? = null,
    )

    fun localPairingInfo(withNonce: Boolean = true): LocalPairingInfo? {
        if (accountId.isBlank()) return null
        val local = recipientStore.forAccount(accountId).filterNot { it.mock }
        val chosen = local.firstOrNull { it.kind == RecipientKind.DevicePq }
            ?: local.firstOrNull { it.kind == RecipientKind.PasskeyPrf }
            ?: local.firstOrNull { it.kind != RecipientKind.Recovery }
            ?: return null
        val label = deviceLabel()
        val wire = with(RecipientPolicy) { chosen.toPolicyWire(label) }
        val wireJson = REGISTRY_JSON.encodeToString(RecipientRegistry.WireEntry.serializer(), wire)
            .toByteArray(Charsets.UTF_8)
        val fp = RageNative.entryFingerprint(wireJson)
        val sas = RageNative.shortSas(wire.id, fp)
        val copyUri = RageNative.pairingUri(wire.id, fp, label)
        val nonce = if (withNonce) RageNative.generatePairingNonce() else null
        val qrUri = if (nonce != null) {
            RageNative.pairingUriWithNonce(wire.id, fp, label, nonce)
        } else {
            copyUri
        }
        return LocalPairingInfo(
            entryId = wire.id,
            displayName = chosen.displayName,
            deviceLabel = label,
            kind = chosen.kind,
            fingerprint = fp,
            shortSas = sas,
            pairingUri = copyUri,
            qrPairingUri = qrUri,
            nonce = nonce,
        )
    }

    private fun ownPublishedIdentityForAck(excludingId: String): Pair<String, String>? {
        if (accountId.isBlank()) return null
        val local = recipientStore.forAccount(accountId)
            .filterNot { it.mock || it.kind == RecipientKind.Recovery || it.id == excludingId }
        if (local.isEmpty()) return null
        val publishedIds = runCatching {
            recipientRegistry.extractFromSnapshot(snapshotIncludingMeta()).mapTo(HashSet()) { it.id }
        }.getOrDefault(emptySet())
        val pool = local.filter { it.id in publishedIds }.ifEmpty { local }
        val chosen = pool.firstOrNull { it.kind == RecipientKind.DevicePq }
            ?: pool.firstOrNull { it.kind == RecipientKind.PasskeyPrf }
            ?: pool.firstOrNull()
            ?: return null
        val wire = with(RecipientPolicy) { chosen.toPolicyWire(deviceLabel()) }
        val wireJson = REGISTRY_JSON.encodeToString(RecipientRegistry.WireEntry.serializer(), wire)
            .toByteArray(Charsets.UTF_8)
        val fp = RageNative.entryFingerprint(wireJson)
        return wire.id to fp
    }

    private fun publishPairAckBestEffort(target: PendingKey, scannedNonce: String?): Boolean {
        val nonce = scannedNonce?.takeIf { it.isNotBlank() } ?: return false
        return runCatching {
            val (ownId, ownFp) = ownPublishedIdentityForAck(excludingId = target.id) ?: return false
            val revokedJson = trustedKeys.revokedFingerprintsJson(accountId)
            val nowMs = System.currentTimeMillis()
            withFreshToken { blob ->
                RageNative.publishPairAck(
                    blob,
                    target.id,
                    target.fingerprint,
                    ownId,
                    ownFp,
                    nonce,
                    revokedJson,
                    nowMs,
                )
            }
        }.getOrDefault(false)
    }

    /**
     * Polls the server registry for an authenticated `PairingAck` bound to
     * `(targetId, targetFp, nonce)`. On match, approves the peer locally, fires
     * best-effort `consumePairAcks`, and returns the verified [PendingKey].
     */
    suspend fun pollPairingAck(
        targetId: String,
        targetFp: String,
        nonce: String,
    ): PendingKey? = withContext(Dispatchers.IO) {
        if (sessionBlob == null || accountId.isBlank() || nonce.isBlank()) return@withContext null
        val revokedJson = trustedKeys.revokedFingerprintsJson(accountId)
        val raw = withFreshToken { blob ->
            RageNative.pollPairAck(blob, targetId, targetFp, nonce, revokedJson)
        } ?: return@withContext null
        val o = JSONObject(String(raw, Charsets.UTF_8))
        val matched = PendingKey(
            id = o.getString("id"),
            kind = o.getString("kind"),
            displayName = o.optString("displayName"),
            deviceLabel = o.optString("deviceLabel"),
            createdAt = o.optLong("createdAt"),
            fingerprint = o.getString("fingerprint"),
        )
        approveKey(matched)
        runCatching {
            withFreshToken { blob ->
                RageNative.consumePairAcks(blob, targetId, targetFp)
            }
        }
        matched
    }

    /** True when either this phone or the account's synced registry already has a paper recovery key. */
    fun hasAccountRecoveryRecipient(): Boolean {
        if (accountId.isNotBlank() &&
            recipientStore.forAccount(accountId).any { it.kind == RecipientKind.Recovery }
        ) {
            return true
        }
        return recipientRegistry.extractFromSnapshot(snapshot()).any { it.kind == RecipientKind.Recovery.name }
    }

    /** Protected items this device can currently decrypt (used for Pair & Sync count). */
    fun readableProtectedItems(): List<VaultItem> {
        if (accountId.isBlank()) return emptyList()
        val local = recipientStore.forAccount(accountId).filter { it.kind != RecipientKind.Recovery }
        val descriptors = local.flatMap { RecipientDescriptors.forStored(it) }.toSet()
        if (descriptors.isEmpty()) return emptyList()
        return snapshot().filter { item ->
            item.rage && item.recipients.any { it in descriptors }
        }
    }

    private data class PairingCandidate(
        val item: VaultItem,
        val current: VaultItem,
        val armored: String,
    )

    private data class PairingReadyUpload(
        val item: VaultItem,
        val current: VaultItem,
        val armoredNew: String,
    )

    /**
     * Approves [target] and re-wraps ALL readable protected items to include it.
     * Uses `DevicePqIdentity.withPairingBatch` so the entire vault batch takes
     * ONE biometric prompt, ONE rayon-parallel JNI rewrap call, and zeroes the
     * PQ seed immediately in `finally` before bounded-concurrency HTTP PUTs.
     * When [scannedNonce] is present (optical QR scan), publishes an HMAC-bound
     * `PairingAck` best-effort so the peer's Show QR session completes in 1 scan.
     */
    suspend fun pairAndSyncAll(
        target: PendingKey,
        activity: androidx.fragment.app.FragmentActivity,
        scannedNonce: String? = null,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
    ): Result<PairingSyncResult> = withContext(Dispatchers.IO) {
        if (sessionBlob == null) return@withContext Result.failure(NotSignedInException())
        runCatching {
            approveKey(target)
            val targets = readableProtectedItems()
            val batchResult = if (targets.isEmpty()) {
                PairingSyncResult(total = 0, synced = 0, skippedUnreadable = 0, failed = emptyList())
            } else {
                val (recipientsBytes, prfBytes) = prepareActiveWrap()
                try {
                    val targetName = target.deviceLabel.ifBlank { target.displayName }
                    val purpose = "Pair & sync ${targets.size} items → $targetName"
                    val devicePq = ragewarden.ragedroid.identities.IdentityResolver.resolveDevicePq(
                        recipientStore = recipientStore,
                        accountId = accountId,
                        activity = activity,
                    )

                    suspend fun runBatch(identities: List<KotlinIdentity>): PairingSyncResult {
                    val synced = AtomicInteger(0)
                    val skipped = AtomicInteger(0)
                    val done = AtomicInteger(0)
                    val failed = Collections.synchronizedList(ArrayList<String>())
                    val progressLock = Any()
                    val rotationLock = Any()

                    fun advanceProgress() {
                        synchronized(progressLock) {
                            onProgress(done.incrementAndGet(), targets.size)
                        }
                    }

                    onProgress(0, targets.size)

                    val candidates = ArrayList<PairingCandidate>(targets.size)
                    for (item in targets) {
                        val current = get(item.id) ?: item
                        val armored = cached.blobMap.byItemId[item.id]
                        if (armored == null) {
                            skipped.incrementAndGet()
                            advanceProgress()
                        } else {
                            candidates += PairingCandidate(item = item, current = current, armored = armored)
                        }
                    }

                    val readyToUpload = ArrayList<PairingReadyUpload>(candidates.size)
                    val scoped = identities.filterIsInstance<ScopedPqBatchIdentity>().firstOrNull()

                    fun rewrapSingleWithFallback(candidate: PairingCandidate, ids: List<KotlinIdentity>) {
                        if (ids.isEmpty()) {
                            skipped.incrementAndGet()
                            advanceProgress()
                            return
                        }
                        val payload = runCatching { decryptTyped(candidate.armored, ids) }.getOrElse { e ->
                            if (e is CancellationException) throw e
                            if (isNoMatchingIdentity(e)) {
                                skipped.incrementAndGet()
                            } else {
                                failed += "${candidate.item.name}: ${e.message}"
                            }
                            advanceProgress()
                            return
                        }
                        try {
                            val armoredNew = String(
                                RageNative.encryptToRecipients(payload, recipientsBytes, prfBytes),
                                Charsets.UTF_8,
                            )
                            readyToUpload += PairingReadyUpload(
                                item = candidate.item,
                                current = candidate.current,
                                armoredNew = armoredNew,
                            )
                        } catch (e: Throwable) {
                            if (e is CancellationException) throw e
                            failed += "${candidate.item.name}: ${e.message}"
                            advanceProgress()
                        } finally {
                            payload.fill(0)
                        }
                    }

                    if (scoped != null && candidates.isNotEmpty()) {
                        val blobsArr = org.json.JSONArray()
                        for (c in candidates) blobsArr.put(c.armored)
                        val blobsJson = blobsArr.toString().toByteArray(Charsets.UTF_8)
                        val rawResults = try {
                            scoped.rewrapBatch(recipientsBytes, prfBytes, blobsJson)
                        } finally {
                            // Seed is no longer needed once batch crypto finishes; wipe before network I/O.
                            scoped.wipe()
                        }
                        val resultsArr = org.json.JSONArray(String(rawResults, Charsets.UTF_8))
                        check(resultsArr.length() == candidates.size) {
                            "rewrapBatch returned ${resultsArr.length()} results for ${candidates.size} items"
                        }
                        val fallbackIdentities = identities.filter { it !== scoped }
                        for ((idx, candidate) in candidates.withIndex()) {
                            val obj = resultsArr.getJSONObject(idx)
                            when {
                                obj.optBoolean("ok", false) -> {
                                    readyToUpload += PairingReadyUpload(
                                        item = candidate.item,
                                        current = candidate.current,
                                        armoredNew = obj.getString("blob"),
                                    )
                                }
                                obj.optBoolean("no_matching", false) -> {
                                    rewrapSingleWithFallback(candidate, fallbackIdentities)
                                }
                                else -> {
                                    val err = obj.optString("error").ifBlank { "rewrap failed" }
                                    failed += "${candidate.item.name}: $err"
                                    advanceProgress()
                                }
                            }
                        }
                    } else {
                        for (candidate in candidates) {
                            rewrapSingleWithFallback(candidate, identities)
                        }
                    }

                    if (readyToUpload.isNotEmpty()) {
                        val sem = Semaphore(6)
                        val emptyEditJson = "{}".toByteArray(Charsets.UTF_8)
                        coroutineScope {
                            readyToUpload.map { upload ->
                                async(Dispatchers.IO) {
                                    sem.withPermit {
                                        runCatching {
                                            conflictChecked {
                                                withFreshToken {
                                                    RageNative.updateCipherPreserving(
                                                        it,
                                                        upload.item.id,
                                                        upload.armoredNew,
                                                        emptyEditJson,
                                                        upload.current.revision,
                                                    )
                                                }
                                            }
                                        }.onSuccess {
                                            synced.incrementAndGet()
                                            synchronized(rotationLock) {
                                                rotationTracker.markItemRotated(accountId, upload.item.id)
                                            }
                                        }.onFailure { e ->
                                            if (e is CancellationException) throw e
                                            failed += "${upload.item.name}: ${e.message}"
                                        }
                                        advanceProgress()
                                    }
                                }
                            }.awaitAll()
                        }
                    }

                    onProgress(targets.size, targets.size)
                    val syncedCount = synced.get()
                    if (syncedCount > 0) {
                        val rageTotal = cached.snapshot?.items?.count { it.rage } ?: 0
                        if (rageTotal > 0 && rotationTracker.rotatedItemIds(accountId).size >= rageTotal) {
                            rotationTracker.markFresh(accountId)
                        }
                        sync().getOrThrow()
                    }
                    auditFeed.record(
                        action = AuditAction.Rotate,
                        item = targetName,
                        reason = "paired & synced $syncedCount/${targets.size} items (${target.shortFingerprint})",
                    )
                    return PairingSyncResult(
                        total = targets.size,
                        synced = syncedCount,
                        skippedUnreadable = skipped.get(),
                        failed = synchronized(failed) { failed.toList() },
                    )
                }

                if (devicePq != null) {
                    devicePq.withPairingBatch(activity, purpose) { scopedIdentity ->
                        runBatch(listOf(scopedIdentity))
                    }
                } else {
                    val fallback = ragewarden.ragedroid.identities.IdentityResolver.resolve(
                        recipientStore = recipientStore,
                        accountId = accountId,
                        activity = activity,
                    ).identities
                    if (fallback.isEmpty()) {
                        PairingSyncResult(targets.size, 0, targets.size, emptyList())
                    } else {
                        runBatch(fallback)
                    }
                }
                } finally {
                    prfBytes.fill(0)
                }
            }
            val ackPublished = publishPairAckBestEffort(target, scannedNonce)
            batchResult.copy(ackPublished = ackPublished)
        }
    }

    /**
     * Descriptions of the recipients [newArmored] lacks that [oldArmored] had,
     * keys the account revoked aside: a key not approved here, or a passkey
     * only another device can reach, that a re-wrap would lock out.
     */
    private fun lostRecipients(oldArmored: String, newArmored: String): List<String> {
        val doc = runCatching { registryDocJson(fresh = false) }.getOrDefault(ByteArray(0))
        val out = org.json.JSONArray(String(RageNative.lostRecipients(oldArmored, newArmored, doc), Charsets.UTF_8))
        return (0 until out.length()).map { out.getJSONObject(it).getString("label") }
    }

    /** Runs a write; a refusal because the item changed on another device becomes [ItemChangedElsewhereException]. */
    private fun <T> conflictChecked(write: () -> T): T =
        try {
            write()
        } catch (e: RuntimeException) {
            if (!isConflict(e)) throw e
            runCatching { syncImpl() }
            throw ItemChangedElsewhereException()
        }

    suspend fun decryptWithRecoveryPhrase(
        itemId: String,
        phrase: String,
        field: String = "",
    ): Result<ByteArray> = withContext(Dispatchers.IO) {
        runCatching {
            val state = cached
            val item = state.snapshot?.items?.firstOrNull { it.id == itemId }
                ?: throw UserFacingException { uiString(R.string.error_item_gone) }
            if (!item.rage) throw UserFacingException { uiString(R.string.error_item_not_protected, item.name) }
            val armored = state.blobMap.byItemId[itemId]
                ?: throw UserFacingException { uiString(R.string.error_item_not_on_device) }
            val secretBytes = RageNative.recoveryFromPhrase(phrase)
            val armoredSecret = String(secretBytes, Charsets.UTF_8)
            val payload = try {
                RageNative.decryptWithSoftwareSecret(
                    armored.toByteArray(Charsets.UTF_8),
                    armoredSecret,
                )
            } finally {
                secretBytes.fill(0)
            }
            try {
                RageNative.protectedField(ItemFields.cipherType(item.kind), payload, field)
            } finally {
                payload.fill(0)
            }
        }
    }

    /** What [importRecoveryPhrase] did. */
    data class PhraseImport(
        val total: Int,
        val rewrapped: Int,
        val notOnPhrase: Int,
        val failed: List<String>,
        val entryName: String?,
        val restoredToRegistry: Boolean,
        /** Items left as they were: re-wrapping them here would remove access for another key. */
        val keptForOtherKeys: List<String> = emptyList(),
        /** The phrase was revoked for this account, so it was not listed again. */
        val revoked: Boolean = false,
    )

    /**
     * Imports a paper recovery phrase: opens every protected item the phrase
     * was a recipient of and writes each back wrapped to the current
     * recipients, so this device's keys open them from then on. A phrase
     * missing from the registry is restored to it. A valid phrase that is
     * neither in the registry nor opens any item is not this account's and is
     * refused before anything is written. The phrase's secret is dropped
     * afterwards; nothing of it is stored.
     */
    suspend fun importRecoveryPhrase(
        phrase: String,
        allowDrop: Boolean = false,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
    ): Result<PhraseImport> = withContext(Dispatchers.IO) {
        if (sessionBlob == null) return@withContext Result.failure(NotSignedInException())
        runCatching {
            // The derived secret stays in a byte array this function wipes; the
            // native side wipes its own copies.
            val secret = RageNative.recoveryFromPhrase(phrase)
            try {
                val pubkey = RageNative.recoveryPubkey(secret)
                sync().getOrThrow()
                if (recipientStore.forAccount(accountId).none { it.kind != RecipientKind.Recovery }) {
                    throw UserFacingException { uiString(R.string.import_needs_a_key_on_this_device) }
                }
                val registry = recipientRegistry.readEntries(snapshotIncludingMeta())
                val entry = registry.firstOrNull { it.recoveryArmoredPubkey == pubkey }
                val localEntry = recipientStore.forAccount(accountId).firstOrNull { it.recoveryArmoredPubkey == pubkey }
                val targets = cached.snapshot?.items.orEmpty().filter { it.rage }
                // First pass: which items the phrase opens. Each payload is wiped
                // at once; the second pass opens one item at a time again.
                val openable = ArrayList<VaultItem>()
                var notOnPhrase = 0
                val failed = ArrayList<String>()
                for (item in targets) {
                    val armored = cached.blobMap.byItemId[item.id] ?: continue
                    runCatching { RageNative.decryptWithSecretBytes(armored.toByteArray(Charsets.UTF_8), secret) }
                        .onSuccess { it.fill(0); openable += item }
                        .onFailure { e -> if (isNoMatchingIdentity(e)) notOnPhrase++ else failed += "${item.name}: ${e.message}" }
                }
                if (entry == null && localEntry == null && openable.isEmpty()) {
                    throw UserFacingException { uiString(R.string.phrase_is_not_this_accounts) }
                }
                var restored = false
                var revoked = false
                var entryName = entry?.displayName ?: localEntry?.displayName
                if (entry == null && localEntry == null) {
                    // Listed in the registry once, not kept as this phone's own key:
                    // a phrase is the account's, and a phone that republished it at
                    // every unlock would bring it back after it was revoked.
                    val name = "Paper recovery (imported)"
                    val now = System.currentTimeMillis()
                    val wire = RecipientRegistry.WireEntry(
                        id = java.util.UUID.randomUUID().toString(),
                        kind = RecipientKind.Recovery.name,
                        displayName = name,
                        deviceLabel = deviceLabel(),
                        createdAt = now,
                        recoveryArmoredPubkey = pubkey,
                    )
                    val wireJson = encodeEntries(listOf(wire))
                    val out = registryWrite(JSONObject().put("publish", org.json.JSONArray(wireJson)))
                    revoked = (out.optJSONArray("refused")?.length() ?: 0) > 0
                    if (!revoked) {
                        val one = org.json.JSONArray(wireJson).getJSONObject(0).toString().toByteArray(Charsets.UTF_8)
                        trustedKeys.approve(accountId, RageNative.entryFingerprint(one))
                        restored = true
                        entryName = name
                    }
                    sync().getOrThrow()
                }
                var rewrapped = 0
                val kept = ArrayList<String>()
                if (openable.isNotEmpty()) {
                    val (recipientsBytes, prfBytes) = prepareActiveWrap()
                    for ((i, item) in openable.withIndex()) {
                        onProgress(i, openable.size)
                        val current = get(item.id) ?: item
                        val armored = cached.blobMap.byItemId[item.id] ?: continue
                        val payload = runCatching { RageNative.decryptWithSecretBytes(armored.toByteArray(Charsets.UTF_8), secret) }
                            .getOrElse { e -> failed += "${item.name}: ${e.message}"; continue }
                        try {
                            val armoredNew = String(RageNative.encryptToRecipients(payload, recipientsBytes, prfBytes), Charsets.UTF_8)
                            if (!allowDrop && lostRecipients(armored, armoredNew).isNotEmpty()) {
                                kept += item.name
                                continue
                            }
                            runCatching {
                                conflictChecked {
                                    withFreshToken {
                                        RageNative.updateCipherPreserving(it, item.id, armoredNew, "{}".toByteArray(Charsets.UTF_8), current.revision)
                                    }
                                }
                            }.onSuccess { rewrapped++ }.onFailure { e ->
                                failed += "${item.name}: ${e.message}"
                            }
                        } finally {
                            payload.fill(0)
                        }
                    }
                    onProgress(openable.size, openable.size)
                    sync().getOrThrow()
                }
                auditFeed.record(
                    action = AuditAction.Recover,
                    item = entryName ?: "recovery phrase",
                    reason = "imported: $rewrapped re-wrapped, $notOnPhrase not on the phrase, ${failed.size} failed, ${kept.size} kept for other keys" +
                        (if (restored) ", entry restored" else "") + (if (revoked) ", phrase is revoked" else ""),
                )
                PhraseImport(targets.size, rewrapped, notOnPhrase, failed, entryName, restored, kept, revoked)
            } finally {
                secret.fill(0)
            }
        }
    }

    /**
     * The name of the recovery key [phrase] belongs to, from the registry or
     * this device's own list, or null when it is not one of this account's.
     * Reads only; nothing is written and nothing of the phrase is kept.
     */
    suspend fun checkRecoveryPhrase(phrase: String): Result<String?> = withContext(Dispatchers.IO) {
        runCatching {
            val secret = RageNative.recoveryFromPhrase(phrase)
            val pubkey = try {
                RageNative.recoveryPubkey(secret)
            } finally {
                secret.fill(0)
            }
            val registry = runCatching { recipientRegistry.readEntries(snapshotIncludingMeta()) }.getOrDefault(emptyList())
            registry.firstOrNull { it.recoveryArmoredPubkey == pubkey }?.displayName
                ?: recipientStore.forAccount(accountId).firstOrNull { it.recoveryArmoredPubkey == pubkey }?.displayName
        }
    }

    private fun isNoMatchingIdentity(e: Throwable): Boolean {
        val m = e.message.orEmpty()
        return m.contains("no matching", ignoreCase = true) || m.contains("NoMatchingKeys", ignoreCase = true) ||
            m.contains("no_matching_identity", ignoreCase = true) || m.contains("no supplied identity", ignoreCase = true)
    }

    /**
     * Protected items none of this device's keys can open: their header names
     * no local recipient. They need another device or the paper phrase
     * ([importRecoveryPhrase]).
     */
    fun itemsNotOpenableHere(): List<VaultItem> {
        if (accountId.isBlank()) return emptyList()
        val key = derivedKey()
        cachedNotOpenable?.let { (k, v) -> if (k == key) return v }
        val local = recipientStore.forAccount(accountId).filter { it.kind != RecipientKind.Recovery }
        val computed = if (local.isEmpty()) {
            emptyList()
        } else {
            // A software key on this device shows in a header only as an anonymous
            // X25519 stanza, so an item carrying one might be ours: not flagged.
            val hasSoftware = local.any { it.kind == RecipientKind.Software }
            val descriptors = local.flatMap { RecipientDescriptors.forStored(it) }.toSet()
            snapshot().filter { item ->
                item.rage && item.recipients.isNotEmpty() &&
                    item.recipients.none { d -> d in descriptors } &&
                    !(hasSoftware && item.recipients.any { StanzaTags.isSoftwareDescriptor(it) })
            }
        }
        cachedNotOpenable = key to computed
        return computed
    }

    /**
     * Same read-modify-write rule as [pushRecipientRegistry], and for the same
     * reason: run against a cold cache this found no marker and returned
     * success without removing anything -- the silent no-op the browser saw when
     * it tried to withdraw its own entry.
     */
    /**
     * Removes [recipientId] from the account and records the revocation, so
     * no device publishes it again (its own included) or encrypts to it.
     */
    suspend fun unpublishRecipient(recipientId: String): Result<Unit> = withContext(Dispatchers.IO) {
        if (sessionBlob == null) return@withContext Result.failure(NotSignedInException())
        runCatching {
            sync().getOrThrow()
            val op = JSONObject().put("revoke", recipientId).put("now", System.currentTimeMillis())
            val out = registryWrite(op)
            if (out.optBoolean("changed")) sync().getOrThrow()
            Unit
        }
    }

    @Volatile
    private var prfTapper: PrfTapper? = null

    fun installPrfTapper(tapper: PrfTapper?) {
        prfTapper = tapper
    }

    val installedPrfTapper: PrfTapper? get() = prfTapper

    private suspend fun encryptForActiveRecipients(plaintext: ByteArray): ByteArray {
        val (recipientsBytes, prfBytes) = prepareActiveWrap()
        return RageNative.encryptToRecipients(plaintext, recipientsBytes, prfBytes)
    }

    /**
     * The active recipient set and its PRF outputs, serialized for
     * [RageNative.encryptToRecipients]. Done once and reused when many items
     * are wrapped in a row, so a passkey is tapped once, not once per item.
     */
    private suspend fun prepareActiveWrap(): Pair<ByteArray, ByteArray> {
        val recipients = collectActiveRecipients(fresh = true)
        if (recipients.isEmpty()) {
            throw NoRecipientsConfiguredException()
        }
        val prfRequests = recipients.mapNotNull { r ->
            when (r) {
                is WireRecipient.Fido2HmacSecret -> PrfRequest.fresh(r.rp_id, r.credential_id)
                is WireRecipient.PasskeyPrf -> PrfRequest.fresh(r.rp_id, r.credential_id)
                else -> null
            }
        }
        val prfInputs = if (prfRequests.isEmpty()) {
            emptyList()
        } else {
            val tapper = prfTapper
                ?: throw PrfTapperNotConfiguredException(prfRequests.size)
            tapper.tap(prfRequests)
        }
        val recipientsBytes = WireJson
            .encodeToString(WireRecipientListSerializer, recipients)
            .toByteArray(Charsets.UTF_8)
        val prfBytes = WireJson
            .encodeToString(WirePrfInputListSerializer, prfInputs)
            .toByteArray(Charsets.UTF_8)
        return recipientsBytes to prfBytes
    }

    /**
     * Delegates to the ONE canonical policy in core (`ragewarden_core::policy`),
     * the same one rageterm and ragemanifest run.
     *
     * This used to be a Kotlin `when` that dropped `RecipientKind.Software`
     * outright, while ragemanifest dropped StrongBox and YubiKey and rageterm
     * dropped PRF kinds. Three filters in three languages meant an item saved
     * here could be cryptographically unopenable in the browser and vice versa,
     * silently, with both clients reporting success. Do not reintroduce the
     * `when`; change `core/src/policy.rs`.
     */
    private fun collectActiveRecipients(fresh: Boolean = false): List<WireRecipient> {
        if (accountId.isBlank()) return emptyList()

        val localStored = recipientStore.forAccount(accountId)
        val label = deviceLabel()
        val localEntries = with(RecipientPolicy) { localStored.map { it.toPolicyWire(label) } }
        // A registry we cannot read fails the save rather than silently wrapping
        // the secret to this device's keys alone (an item that looks saved and
        // that no other client can open). Only keys this phone trusts are
        // wrapped to: one added to the registry since is pending until approved
        // here, whoever added it (core::trust).
        val registryEntries = review(fresh).trusted

        val selection = RecipientPolicy.select(
            registry = registryEntries,
            local = localEntries,
            localPrfEntryIds = RecipientPolicy.localPrfEntryIds(localStored),
        )

        for (skip in selection.skipped) {
            android.util.Log.w(
                "BitwardenVaultRepository",
                "recipient ${skip.id} (${skip.kind}) not wrapped: ${skip.reason}",
            )
        }
        return selection.recipients
    }

    class NotSignedInException : UserFacingException(text = { uiString(R.string.error_signed_out) })

    class VaultLockedException : UserFacingException(text = { uiString(R.string.error_vault_locked) })

    /** The item changed on another device since this phone's copy; nothing was written. */
    class ItemChangedElsewhereException : UserFacingException(text = { uiString(R.string.error_item_changed_elsewhere) })

    /**
     * Writing the item would remove access for [lost] (keys not approved on
     * this phone, or passkeys only another device can reach). Nothing was
     * written; an edit may be confirmed with `ItemEdit.allowDrop`.
     */
    class WouldDropRecipientsException(val itemName: String, val lost: List<String>) :
        UserFacingException(text = { uiString(R.string.error_would_drop_recipients, itemName, lost.joinToString(", ")) })

    /** Changes made offline still wait: the server copy must not replace the saved one yet. */
    class OfflineException : RuntimeException("transport: offline changes are waiting for the network")

    class LegacyKdfException(val iterations: Int) :
        UserFacingException(text = { uiString(R.string.error_legacy_kdf, iterations, DEFAULT_KDF_ITERATIONS) }) {
        companion object {
            private val GOT = Regex("only (\\d+) PBKDF2 iterations")
            fun from(e: Throwable): LegacyKdfException? =
                GOT.find(e.message.orEmpty())?.groupValues?.get(1)?.toIntOrNull()?.let(::LegacyKdfException)
        }
    }

    class SessionExpiredException(cause: Throwable) : UserFacingException(cause, text = { uiString(R.string.error_session_expired) })

    companion object {
        internal fun isUnauthorized(e: Throwable): Boolean = "server returned 401" in e.message.orEmpty()

        internal fun isConflict(e: Throwable): Boolean = "conflict:" in e.message.orEmpty()

        private val REGISTRY_JSON = kotlinx.serialization.json.Json { ignoreUnknownKeys = true; encodeDefaults = true }

        /** No route to the server, as opposed to the server refusing. */
        internal fun isOffline(e: Throwable): Boolean = "transport:" in e.message.orEmpty()

        internal fun isRejectedCredential(e: Throwable): Boolean {
            val m = e.message.orEmpty().lowercase()
            return "invalid_grant" in m || "username or password is incorrect" in m || "server returned 400" in m
        }

        const val DEFAULT_KDF_ITERATIONS: Int = 600_000
        const val DEFAULT_DEVICE_NAME: String = "ragedroid-android"
        private const val EXPECTED_KEYSTORE_PUBKEY_HEX_LEN: Int = 33 * 2
    }

    private data class SessionMeta(
        val blobRef: ByteArray,
        val email: String,
        val serverUrl: String,
        val accountId: String,
        val kdfType: Int,
        val kdfIterations: Int,
        val kdfMemoryMib: Int,
        val kdfParallelism: Int,
    )

    @Volatile
    private var cachedSessionMeta: SessionMeta? = null

    private fun sessionMeta(): SessionMeta? {
        val blob = sessionBlob ?: return null
        cachedSessionMeta?.let { if (it.blobRef === blob) return it }
        val obj = runCatching { JSONObject(String(blob, Charsets.UTF_8)) }.getOrNull() ?: return null
        val api = obj.optString("apiUrl", "")
        val meta = SessionMeta(
            blobRef = blob,
            email = obj.optString("email", ""),
            serverUrl = if (api.isNotEmpty()) api else obj.optString("identityUrl", ""),
            accountId = obj.optString("userId", ""),
            kdfType = obj.optInt("kdfType", KdfSummary.PBKDF2),
            kdfIterations = obj.optInt("kdfIterations", DEFAULT_KDF_ITERATIONS),
            kdfMemoryMib = obj.optInt("kdfMemoryMib", 0),
            kdfParallelism = obj.optInt("kdfParallelism", 0),
        )
        cachedSessionMeta = meta
        return meta
    }

    val email: String get() = sessionMeta()?.email ?: ""

    val serverUrl: String get() = sessionMeta()?.serverUrl ?: ""

    val accountId: String get() = sessionMeta()?.accountId ?: ""

    val kdfIterations: Int get() = sessionMeta()?.kdfIterations ?: DEFAULT_KDF_ITERATIONS

    val kdf: KdfSummary
        get() {
            val m = sessionMeta()
            return KdfSummary(
                type = m?.kdfType ?: KdfSummary.PBKDF2,
                iterations = m?.kdfIterations ?: DEFAULT_KDF_ITERATIONS,
                memoryMib = m?.kdfMemoryMib ?: 0,
                parallelism = m?.kdfParallelism ?: 0,
            )
        }

    suspend fun verifyMasterPassword(pw: String): Result<Boolean> = withContext(Dispatchers.IO) {
        val blob = sessionBlob ?: return@withContext Result.failure(NotSignedInException())
        runCatching {
            if (SessionBlobs.hasProtectedKey(blob)) {
                val probe = RageNative.unlockSession(SessionBlobs.strip(blob), pw)
                val ok = probe.isNotEmpty()
                probe.fill(0)
                ok
            } else {
                val fresh = reauthenticateOnline(blob, pw) ?: return@runCatching false
                installUnlocked(fresh)
                true
            }
        }
    }

    suspend fun deleteCipher(itemId: String): Result<Unit> = withContext(Dispatchers.IO) {
        val blob = sessionBlob ?: return@withContext Result.failure(NotSignedInException())
        val target = get(itemId)
        runCatching {
            val prior = cached.blobMap.byItemId[itemId]
            val history = if (target != null && target.rage && prior != null) historyOf(target, prior, deleted = true) else null
            val op = JSONObject().put("op", "deleteCipher").put("id", itemId)
            val prevState = applyOptimisticRemove(itemId)
            val queued = try {
                writeOrQueue("delete", op, history) { RageNative.deleteCipher(it, itemId) }
            } catch (t: Throwable) {
                rollbackCache(prevState)
                throw t
            }
            if (queued != null) {
                // Offline delete already decoded the patched vault copy inside writeOrQueue.
                Unit
            }
            val acct = accountId
            val targetName = target?.name ?: itemId
            val targetSite = target?.site?.takeIf { it.isNotBlank() }
            syncScope.launch {
                if (acct.isNotBlank()) runCatching { historyStore.clearItem(acct, itemId) }
                runCatching {
                    auditFeed.record(
                        action = AuditAction.Delete,
                        item = targetName,
                        site = targetSite,
                    )
                }
            }
            Unit
        }
    }

    suspend fun deleteItem(itemId: String): Result<Unit> = deleteCipher(itemId)

    suspend fun listFolders(): Result<ImmutableList<Folder>> = withContext(Dispatchers.IO) {
        val blob = sessionBlob ?: return@withContext Result.failure(NotSignedInException())
        runCatching {
            val savedFolders = cached.snapshot?.folders
            if (savedFolders != null && offlineQueue.hasPending()) return@runCatching savedFolders
            val raw = try {
                withFreshToken { RageNative.listFolders(it) }
            } catch (e: RuntimeException) {
                if (isOffline(e) && savedFolders != null) return@runCatching savedFolders
                throw e
            }
            val arr = org.json.JSONArray(String(raw, Charsets.UTF_8))
            val out = mutableListOf<Folder>()
            for (i in 0 until arr.length()) {
                val f = arr.optJSONObject(i) ?: continue
                val id = f.optString("id")
                if (id.isEmpty()) continue
                out.add(Folder(id = id, name = f.optString("name")))
            }
            kotlinx.collections.immutable.persistentListOf<Folder>().addAll(out)
        }
    }

    suspend fun createFolder(name: String): Result<Folder> = withContext(Dispatchers.IO) {
        val blob = sessionBlob ?: return@withContext Result.failure(NotSignedInException())
        runCatching {
            var bytes = ByteArray(0)
            val queued = writeOrQueue("folder", JSONObject().put("op", "createFolder").put("name", name)) { bytes = RageNative.createFolder(it, name) }
            auditFeed.record(AuditAction.CreateFolder, name)
            if (queued != null) return@runCatching Folder(id = queued.getJSONObject(0).optString("offlineId"), name = name)
            val parsed = JSONObject(String(bytes, Charsets.UTF_8))
            cached = emptyCache()
            clearDerivedCaches()
            Folder(id = parsed.optString("id"), name = parsed.optString("name"))
        }
    }

    suspend fun updateFolder(folderId: String, name: String): Result<Folder> = withContext(Dispatchers.IO) {
        val blob = sessionBlob ?: return@withContext Result.failure(NotSignedInException())
        runCatching {
            var bytes = ByteArray(0)
            val op = JSONObject().put("op", "updateFolder").put("id", folderId).put("name", name)
            val queued = writeOrQueue("folder", op) { bytes = RageNative.updateFolder(it, folderId, name) }
            auditFeed.record(AuditAction.RenameFolder, name)
            if (queued != null) return@runCatching Folder(id = folderId, name = name)
            val parsed = JSONObject(String(bytes, Charsets.UTF_8))
            cached = emptyCache()
            clearDerivedCaches()
            Folder(id = parsed.optString("id"), name = parsed.optString("name"))
        }
    }

    suspend fun deleteFolder(folderId: String): Result<Unit> = withContext(Dispatchers.IO) {
        val blob = sessionBlob ?: return@withContext Result.failure(NotSignedInException())
        runCatching {
            val queued = writeOrQueue("folder", JSONObject().put("op", "deleteFolder").put("id", folderId)) { RageNative.deleteFolder(it, folderId) }
            auditFeed.record(AuditAction.DeleteFolder, folderId)
            if (queued == null) {
                cached = emptyCache()
                clearDerivedCaches()
            }
            Unit
        }
    }
}
