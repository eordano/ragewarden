package ragewarden.ragedroid.data

import android.util.JsonReader
import android.util.JsonToken
import java.io.ByteArrayInputStream
import java.io.InputStreamReader
import kotlinx.collections.immutable.ImmutableList
import kotlinx.collections.immutable.ImmutableMap
import kotlinx.collections.immutable.persistentListOf
import kotlinx.collections.immutable.persistentMapOf
import kotlinx.collections.immutable.toImmutableList
import kotlinx.collections.immutable.toPersistentList
import org.json.JSONArray
import org.json.JSONObject
import ragewarden.ragedroid.model.NO_FOLDER
import ragewarden.ragedroid.model.VaultItem
import ragewarden.ragedroid.model.VaultItemKind

/**
 * Cipher names the three clients use as storage for their own bookkeeping.
 * None of them is a user item, and a vault list that shows one is wrong twice:
 * it offers to edit machinery, and it inflates the item count in the header.
 *
 * The list is the union across all three clients, not just ours, because the
 * vault is shared. Only ragedroid's own marker was excluded before, which meant
 * a vault that rageterm or the browser had also touched rendered:
 *  - `Ragewarden Recipients (do not edit)` -- rageterm's *private* recipient
 *    list (`rageterm/src/recipients.rs:20`), one bogus row, observed inflating
 *    the header to "3 items · 2 protected"
 *  - one `__ragewarden_history_v1__:<cipherId>` row per item the browser has
 *    ever edited (`ragemanifest/src/wasm/sync.rs:1045`), so the junk grew with
 *    every browser edit
 *
 * Matching is by family, not by literal: the history name carries a cipher id,
 * so there is no fixed string to compare against. Adding a marker anywhere in
 * the ecosystem means adding it here.
 */
object VaultMetaNames {
    /** `rageterm/src/recipients.rs::RECIPIENT_LIST_NAME`. */
    const val RAGETERM_RECIPIENT_LIST: String = "Ragewarden Recipients (do not edit)"

    /**
     * `core/src/history.rs::MARKER_NAME`: the account's one history document,
     * which every client writes.
     */
    const val HISTORY: String = "__ragewarden_history_v2__"

    /**
     * `core/src/history.rs::LEGACY_MARKER_NAME`: rageterm's earlier single
     * document under this name, and ragemanifest's per-cipher ones named
     * `"$HISTORY_V1:<cipherId>"`.
     */
    const val HISTORY_V1: String = "__ragewarden_history_v1__"

    fun isMeta(name: String): Boolean =
        name == RecipientRegistry.MARKER_NAME ||
            name == RAGETERM_RECIPIENT_LIST ||
            name == HISTORY ||
            name.startsWith("$HISTORY:") ||
            name == HISTORY_V1 ||
            name.startsWith("$HISTORY_V1:")
}

data class ParsedVault(
    val snapshot: VaultSnapshot,
    val visibleItems: ImmutableList<VaultItem>,
    val itemsById: Map<String, VaultItem>,
    val blobMap: CipherRageBlobMap,
)

data class VaultSnapshot(
    val items: ImmutableList<VaultItem>,
    val folders: ImmutableList<Folder> = persistentListOf(),
) {
    companion object {
        /**
         * Single-pass streaming parse of `RageNative.decryptVault` output using
         * `android.util.JsonReader`, avoiding intermediate `org.json.JSONObject`
         * DOM allocation and double-walking the items array.
         */
        fun parseFull(bytes: ByteArray): ParsedVault {
            val allItems = ArrayList<VaultItem>(64)
            val visible = ArrayList<VaultItem>(64)
            val byId = HashMap<String, VaultItem>(64)
            val blobs = HashMap<String, String>(64)
            val folders = ArrayList<Folder>(16)

            JsonReader(InputStreamReader(ByteArrayInputStream(bytes), Charsets.UTF_8)).use { r ->
                r.beginObject()
                while (r.hasNext()) {
                    when (r.nextName()) {
                        "items" -> {
                            if (r.peek() == JsonToken.NULL) {
                                r.nextNull()
                            } else {
                                r.beginArray()
                                while (r.hasNext()) {
                                    val (item, blob) = readItem(r)
                                    allItems.add(item)
                                    byId[item.id] = item
                                    if (!VaultMetaNames.isMeta(item.name)) visible.add(item)
                                    if (item.rage && !blob.isNullOrBlank()) blobs[item.id] = blob
                                }
                                r.endArray()
                            }
                        }
                        "folders" -> {
                            if (r.peek() == JsonToken.NULL) {
                                r.nextNull()
                            } else {
                                r.beginArray()
                                while (r.hasNext()) {
                                    if (r.peek() == JsonToken.NULL) {
                                        r.nextNull()
                                    } else {
                                        var fid = ""
                                        var fname = ""
                                        r.beginObject()
                                        while (r.hasNext()) {
                                            when (r.nextName()) {
                                                "id" -> fid = readNullableString(r) ?: ""
                                                "name" -> fname = readNullableString(r) ?: ""
                                                else -> r.skipValue()
                                            }
                                        }
                                        r.endObject()
                                        if (fid.isNotEmpty()) folders.add(Folder(fid, fname))
                                    }
                                }
                                r.endArray()
                            }
                        }
                        else -> r.skipValue()
                    }
                }
                r.endObject()
            }

            folders.sortBy { it.name.lowercase() }
            val snap = VaultSnapshot(allItems.toImmutableList(), folders.toImmutableList())
            return ParsedVault(
                snapshot = snap,
                visibleItems = visible.toPersistentList(),
                itemsById = byId,
                blobMap = CipherRageBlobMap(blobs),
            )
        }

        fun parseSingleItem(bytes: ByteArray): Pair<VaultItem, String?> {
            JsonReader(InputStreamReader(ByteArrayInputStream(bytes), Charsets.UTF_8)).use { r ->
                return readItem(r)
            }
        }

        private fun readNullableString(r: JsonReader): String? {
            if (r.peek() == JsonToken.NULL) {
                r.nextNull()
                return null
            }
            return r.nextString()
        }

        private fun readNonBlankString(r: JsonReader): String? =
            readNullableString(r)?.ifBlank { null }

        private fun readStringList(r: JsonReader): ImmutableList<String> {
            if (r.peek() == JsonToken.NULL) {
                r.nextNull()
                return persistentListOf()
            }
            val list = ArrayList<String>(4)
            r.beginArray()
            while (r.hasNext()) {
                if (r.peek() == JsonToken.NULL) r.nextNull() else list.add(r.nextString())
            }
            r.endArray()
            return if (list.isEmpty()) persistentListOf() else list.toImmutableList()
        }

        private fun readStringMap(r: JsonReader): Map<String, String>? {
            if (r.peek() == JsonToken.NULL) {
                r.nextNull()
                return null
            }
            val map = LinkedHashMap<String, String>()
            r.beginObject()
            while (r.hasNext()) {
                val key = r.nextName()
                val value = readNullableString(r)
                if (!value.isNullOrEmpty()) map[key] = value
            }
            r.endObject()
            return map
        }

        private fun readItem(r: JsonReader): Pair<VaultItem, String?> {
            var id = ""
            var name = ""
            var username = ""
            var site = ""
            var folder = NO_FOLDER
            var folderId: String? = null
            var rage = false
            var recipients: ImmutableList<String> = persistentListOf()
            var lastUsed = ""
            var history = 0
            var rageBlob: String? = null
            var plainPassword = ""
            var totpSeed: String? = null
            var notes: String? = null
            var favorite = false
            var cipherType = 1
            var card: Map<String, String>? = null
            var identity: Map<String, String>? = null
            var ssh: Map<String, String>? = null
            var protectedFields: ImmutableList<String> = persistentListOf()
            var revision: String? = null

            r.beginObject()
            while (r.hasNext()) {
                when (r.nextName()) {
                    "id" -> id = readNullableString(r) ?: ""
                    "name" -> name = readNonBlankString(r) ?: ""
                    "username" -> username = readNonBlankString(r) ?: ""
                    "site" -> site = readNonBlankString(r) ?: ""
                    "folder" -> folder = readNonBlankString(r) ?: NO_FOLDER
                    "folderId" -> folderId = readNonBlankString(r)
                    "rage" -> rage = if (r.peek() == JsonToken.NULL) { r.nextNull(); false } else r.nextBoolean()
                    "recipients" -> recipients = readStringList(r)
                    "lastUsed" -> lastUsed = readNonBlankString(r) ?: ""
                    "history" -> history = if (r.peek() == JsonToken.NULL) { r.nextNull(); 0 } else r.nextInt()
                    "rageBlob" -> rageBlob = readNullableString(r)
                    "plainPassword" -> plainPassword = readNonBlankString(r) ?: ""
                    "totpSeed" -> totpSeed = readNonBlankString(r)
                    "notes" -> notes = readNonBlankString(r)
                    "favorite" -> favorite = if (r.peek() == JsonToken.NULL) { r.nextNull(); false } else r.nextBoolean()
                    "cipherType" -> cipherType = if (r.peek() == JsonToken.NULL) { r.nextNull(); 1 } else r.nextInt()
                    "card" -> card = readStringMap(r)
                    "identity" -> identity = readStringMap(r)
                    "ssh" -> ssh = readStringMap(r)
                    "protectedFields" -> protectedFields = readStringList(r)
                    "revision" -> revision = readNullableString(r)?.ifEmpty { null }
                    else -> r.skipValue()
                }
            }
            r.endObject()

            val kind = when (cipherType) {
                1 -> VaultItemKind.Login
                2 -> VaultItemKind.Note
                3 -> VaultItemKind.Card
                4 -> VaultItemKind.Identity
                else -> if (ssh != null) VaultItemKind.SshKey else VaultItemKind.Login
            }
            fun optMap(m: Map<String, String>?, k: String): String? = m?.get(k)?.ifBlank { null }
            val identityFullName = identity?.let {
                listOfNotNull(optMap(it, "firstName"), optMap(it, "middleName"), optMap(it, "lastName"))
                    .joinToString(" ").ifBlank { null }
            }
            val identityAddress = identity?.let {
                val parts = listOfNotNull(
                    optMap(it, "address1"),
                    optMap(it, "address2"),
                    optMap(it, "address3"),
                    optMap(it, "city"),
                    optMap(it, "state"),
                    optMap(it, "postalCode"),
                    optMap(it, "country"),
                )
                if (parts.isEmpty()) null else parts.joinToString(", ")
            }
            val block: ImmutableMap<String, String> = if (card == null && identity == null && ssh == null) {
                persistentMapOf()
            } else {
                val out = LinkedHashMap<String, String>()
                fun copy(src: Map<String, String>?, names: List<String>, rename: Map<String, String> = emptyMap()) {
                    if (src == null) return
                    for (n in names) {
                        val dtoKey = rename[n] ?: n
                        src[dtoKey]?.takeIf { it.isNotEmpty() }?.let { out[n] = it }
                    }
                }
                copy(card, ItemFields.CARD)
                copy(identity, ItemFields.IDENTITY)
                copy(ssh, ItemFields.SSH_KEY, mapOf("keyFingerprint" to "fingerprint"))
                if (out.isEmpty()) persistentMapOf() else persistentMapOf<String, String>().putAll(out)
            }

            val item = VaultItem(
                id = id,
                name = name,
                username = username,
                site = site,
                folder = folder,
                folderId = folderId,
                rage = rage,
                recipients = recipients,
                password = if (rage) "" else plainPassword,
                totpSeed = totpSeed,
                notes = notes,
                lastUsed = lastUsed,
                history = history,
                favorite = favorite,
                kind = kind,
                cardNumber = optMap(card, "number"),
                cvv = optMap(card, "code"),
                expiry = card?.let {
                    val m = optMap(it, "expMonth")
                    val y = optMap(it, "expYear")
                    if (m != null && y != null) "$m/$y" else null
                },
                cardholder = optMap(card, "cardholderName"),
                brand = optMap(card, "brand"),
                fullName = identityFullName,
                dob = optMap(identity, "dob"),
                address = identityAddress,
                phone = optMap(identity, "phone"),
                email = optMap(identity, "email"),
                nationalId = optMap(identity, "ssn") ?: optMap(identity, "passportNumber"),
                keyType = optMap(ssh, "keyType"),
                fingerprint = optMap(ssh, "fingerprint"),
                publicKey = optMap(ssh, "publicKey"),
                privateKey = optMap(ssh, "privateKey"),
                comment = optMap(ssh, "comment"),
                passphrase = optMap(ssh, "passphrase"),
                block = block,
                protectedFields = protectedFields,
                revision = revision,
            )
            return item to rageBlob
        }

        fun fromJsonObject(obj: JSONObject): VaultSnapshot {
            val arr = obj.optJSONArray("items") ?: JSONArray()
            val out = ArrayList<VaultItem>(arr.length())
            for (i in 0 until arr.length()) {
                out.add(parseItem(arr.getJSONObject(i)))
            }
            val fs = obj.optJSONArray("folders") ?: JSONArray()
            val folders = (0 until fs.length()).mapNotNull { i ->
                fs.optJSONObject(i)?.let { f -> f.optString("id").takeIf { it.isNotEmpty() }?.let { Folder(it, f.optString("name")) } }
            }
            return VaultSnapshot(out.toImmutableList(), folders.sortedBy { it.name.lowercase() }.toImmutableList())
        }

        fun fromJson(bytes: ByteArray): VaultSnapshot =
            fromJsonObject(JSONObject(String(bytes, Charsets.UTF_8)))

        private fun parseItem(o: JSONObject): VaultItem {
            val recipientsArr = o.optJSONArray("recipients") ?: JSONArray()
            val recipients = (0 until recipientsArr.length())
                .map { recipientsArr.getString(it) }
                .toImmutableList()
            fun optStr(key: String): String? {
                if (!o.has(key) || o.isNull(key)) return null
                return o.optString(key).ifBlank { null }
            }
            val cipherType = if (o.has("cipherType") && !o.isNull("cipherType")) {
                o.optInt("cipherType", 1)
            } else {
                1
            }
            val kind = mapKind(cipherType, o)
            val card = o.optJSONObject("card")
            val identity = o.optJSONObject("identity")
            val ssh = o.optJSONObject("ssh")
            fun optFromObj(src: JSONObject?, key: String): String? {
                if (src == null) return null
                if (!src.has(key) || src.isNull(key)) return null
                return src.optString(key).ifBlank { null }
            }
            val identityFullName = identity?.let {
                val first = optFromObj(it, "firstName")
                val middle = optFromObj(it, "middleName")
                val last = optFromObj(it, "lastName")
                listOfNotNull(first, middle, last).joinToString(" ").ifBlank { null }
            }
            val identityAddress = identity?.let {
                val parts = listOfNotNull(
                    optFromObj(it, "address1"),
                    optFromObj(it, "address2"),
                    optFromObj(it, "address3"),
                    optFromObj(it, "city"),
                    optFromObj(it, "state"),
                    optFromObj(it, "postalCode"),
                    optFromObj(it, "country"),
                )
                if (parts.isEmpty()) null else parts.joinToString(", ")
            }
            return VaultItem(
                id = o.getString("id"),
                name = optStr("name") ?: "",
                username = optStr("username") ?: "",
                site = optStr("site") ?: "",
                folder = optStr("folder") ?: ragewarden.ragedroid.model.NO_FOLDER,
                folderId = optStr("folderId"),
                rage = o.optBoolean("rage"),
                recipients = recipients,
                password = if (o.optBoolean("rage")) "" else (optStr("plainPassword") ?: ""),
                totpSeed = optStr("totpSeed"),
                notes = optStr("notes"),
                lastUsed = optStr("lastUsed") ?: "",
                history = o.optInt("history", 0),
                favorite = o.optBoolean("favorite"),
                kind = kind,
                cardNumber = optFromObj(card, "number"),
                cvv = optFromObj(card, "code"),
                expiry = card?.let {
                    val month = optFromObj(it, "expMonth")
                    val year = optFromObj(it, "expYear")
                    when {
                        month != null && year != null -> "$month/$year"
                        else -> null
                    }
                },
                cardholder = optFromObj(card, "cardholderName"),
                brand = optFromObj(card, "brand"),
                fullName = identityFullName,
                dob = optFromObj(identity, "dob"),
                address = identityAddress,
                phone = optFromObj(identity, "phone"),
                email = optFromObj(identity, "email"),
                nationalId = optFromObj(identity, "ssn") ?: optFromObj(identity, "passportNumber"),
                keyType = optFromObj(ssh, "keyType"),
                fingerprint = optFromObj(ssh, "fingerprint"),
                publicKey = optFromObj(ssh, "publicKey"),
                privateKey = optFromObj(ssh, "privateKey"),
                comment = optFromObj(ssh, "comment"),
                passphrase = optFromObj(ssh, "passphrase"),
                block = blockOf(card, identity, ssh),
                protectedFields = o.optJSONArray("protectedFields")
                    ?.let { a -> (0 until a.length()).map(a::getString) }
                    .orEmpty()
                    .toImmutableList(),
                revision = o.optString("revision").ifEmpty { null },
            )
        }

        private fun blockOf(card: JSONObject?, identity: JSONObject?, ssh: JSONObject?): kotlinx.collections.immutable.ImmutableMap<String, String> {
            val out = LinkedHashMap<String, String>()
            fun copy(src: JSONObject?, names: List<String>, rename: Map<String, String> = emptyMap()) {
                if (src == null) return
                for (name in names) {
                    val dtoKey = rename[name] ?: name
                    if (src.has(dtoKey) && !src.isNull(dtoKey)) src.optString(dtoKey).takeIf { it.isNotEmpty() }?.let { out[name] = it }
                }
            }
            copy(card, ItemFields.CARD)
            copy(identity, ItemFields.IDENTITY)
            copy(ssh, ItemFields.SSH_KEY, mapOf("keyFingerprint" to "fingerprint"))
            return kotlinx.collections.immutable.persistentMapOf<String, String>().putAll(out)
        }

        private fun mapKind(cipherType: Int, o: JSONObject): VaultItemKind = when (cipherType) {
            1 -> VaultItemKind.Login
            2 -> VaultItemKind.Note
            3 -> VaultItemKind.Card
            4 -> VaultItemKind.Identity
            else -> if (o.optJSONObject("ssh") != null) VaultItemKind.SshKey else VaultItemKind.Login
        }
    }
}

data class CipherRageBlobMap(val byItemId: Map<String, String>) {
    companion object {
        fun fromJsonObject(obj: JSONObject): CipherRageBlobMap {
            val arr = obj.optJSONArray("items") ?: JSONArray()
            val out = HashMap<String, String>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                if (!o.optBoolean("rage")) continue
                if (!o.has("rageBlob") || o.isNull("rageBlob")) continue
                val blob = o.optString("rageBlob")
                if (blob.isNotBlank()) out[o.getString("id")] = blob
            }
            return CipherRageBlobMap(out)
        }

        fun fromJson(bytes: ByteArray): CipherRageBlobMap =
            fromJsonObject(JSONObject(String(bytes, Charsets.UTF_8)))
    }
}
