package ragewarden.ragedroid.data

import android.content.Context
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.inject.Inject
import javax.inject.Singleton
import org.json.JSONArray
import org.json.JSONObject

/**
 * Item and folder writes made without a network, waiting to be sent.
 *
 * Each `http` entry is a request exactly as the core built it (names and
 * fields under the account keys, protected values age-sealed to their
 * recipients); a `history` entry holds an item's prior, already sealed,
 * payload. Nothing here is plaintext, and the file is sealed under a Keystore
 * key besides, like [VaultCache].
 *
 * A change that could not be sent because its item changed elsewhere is set
 * aside as a conflict: only its kind and item id are kept, to say so.
 */
@Singleton
class OfflineQueue internal constructor(
    private val file: File,
    private val keys: AeadKeySource,
) {
    @Inject
    constructor(@ApplicationContext context: Context) : this(
        File(context.noBackupFilesDir, "offlinequeue.v1.bin"),
        KeystorePrefs.keySourceOverride ?: AndroidKeystoreKeys,
    )

    data class Conflict(val kind: String, val cipherId: String?, val reason: String)

    private var loaded: Pair<MutableList<JSONObject>, MutableList<Conflict>>? = null

    @Synchronized
    fun pending(): List<JSONObject> = state().first.map { JSONObject(it.toString()) }

    @Synchronized
    fun waitingCount(): Int = state().first.count { it.optString("kind") == "http" }

    @Synchronized
    fun conflictCount(): Int = state().second.size

    @Synchronized
    fun hasPending(): Boolean = state().first.isNotEmpty()

    @Synchronized
    fun conflicts(): List<Conflict> = state().second.toList()

    /**
     * Appends one write's entries. A request on an item that already has a
     * change waiting is sent after it, so it is not checked against the
     * revision the earlier one replaces.
     */
    @Synchronized
    fun append(history: JSONObject?, requests: JSONArray, kind: String) {
        val (pending, _) = state()
        val touched = pending.mapNotNull { e -> e.optJSONObject("req")?.optString("cipherId")?.takeIf { it.isNotEmpty() } }.toMutableSet()
        history?.let { pending.add(JSONObject(it.toString()).put("kind", "history")) }
        for (i in 0 until requests.length()) {
            val req = requests.getJSONObject(i)
            val id = req.optString("cipherId")
            if (id.isNotEmpty() && id in touched) req.remove("baseRevision")
            if (id.isNotEmpty()) touched.add(id)
            pending.add(JSONObject().put("kind", "http").put("change", kind).put("req", req))
        }
        persist()
    }

    /** Drops the first entry once it was sent; ids made offline become [serverIds]. */
    @Synchronized
    fun sent(serverIds: Map<String, String> = emptyMap()) {
        val (pending, _) = state()
        if (pending.isNotEmpty()) pending.removeAt(0)
        if (serverIds.isNotEmpty()) {
            for (i in pending.indices) {
                var text = pending[i].toString()
                serverIds.forEach { (off, srv) -> text = text.replace(off, srv) }
                pending[i] = JSONObject(text)
            }
        }
        persist()
    }

    /** Sets the first entry aside, and every later one on the same item with it. */
    @Synchronized
    fun setAside(reason: String) {
        val (pending, conflicts) = state()
        if (pending.isEmpty()) return
        val first = pending.removeAt(0)
        val id = cipherIdOf(first)
        conflicts.add(Conflict(kindOf(first), id, reason))
        if (id != null) {
            val it = pending.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (cipherIdOf(e) == id || e.toString().contains(id)) {
                    conflicts.add(Conflict(kindOf(e), id, reason))
                    it.remove()
                }
            }
        }
        persist()
    }

    @Synchronized
    fun dismissConflicts() {
        state().second.clear()
        persist()
    }

    @Synchronized
    fun clear() {
        loaded = null
        file.delete()
    }

    private fun kindOf(e: JSONObject): String = if (e.optString("kind") == "history") "history" else e.optString("change", "edit")

    private fun cipherIdOf(e: JSONObject): String? {
        val req = e.optJSONObject("req")
        val id = req?.optString("cipherId")?.takeIf { it.isNotEmpty() }
            ?: req?.optString("offlineId")?.takeIf { it.isNotEmpty() }
            ?: e.optString("cipherId").takeIf { it.isNotEmpty() }
        return id
    }

    private fun state(): Pair<MutableList<JSONObject>, MutableList<Conflict>> {
        loaded?.let { return it }
        val parsed = runCatching { read() }.getOrNull()
        val pending = mutableListOf<JSONObject>()
        val conflicts = mutableListOf<Conflict>()
        if (parsed != null) {
            val p = parsed.optJSONArray("pending") ?: JSONArray()
            for (i in 0 until p.length()) p.optJSONObject(i)?.let(pending::add)
            val c = parsed.optJSONArray("conflicts") ?: JSONArray()
            for (i in 0 until c.length()) {
                val o = c.optJSONObject(i) ?: continue
                conflicts.add(Conflict(o.optString("kind"), o.optString("cipherId").ifEmpty { null }, o.optString("reason")))
            }
        }
        return (pending to conflicts).also { loaded = it }
    }

    private fun persist() {
        val (pending, conflicts) = state()
        if (pending.isEmpty() && conflicts.isEmpty()) {
            file.delete()
            return
        }
        val doc = JSONObject()
            .put("pending", JSONArray(pending))
            .put(
                "conflicts",
                JSONArray(conflicts.map { JSONObject().put("kind", it.kind).put("cipherId", it.cipherId ?: "").put("reason", it.reason) }),
            )
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, keys.aesKey(ALIAS))
        val sealed = cipher.iv + cipher.doFinal(doc.toString().toByteArray(Charsets.UTF_8))
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeBytes(sealed)
        if (!tmp.renameTo(file)) {
            tmp.delete()
            error("could not replace offline queue")
        }
    }

    private fun read(): JSONObject? {
        if (!file.exists()) return null
        val sealed = file.readBytes()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, keys.aesKey(ALIAS), GCMParameterSpec(128, sealed, 0, IV_LEN))
        return JSONObject(String(cipher.doFinal(sealed, IV_LEN, sealed.size - IV_LEN), Charsets.UTF_8))
    }

    private companion object {
        const val ALIAS = "ragewarden.offlinequeue.aead.v1"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_LEN = 12
    }
}
