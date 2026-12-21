package ragewarden.ragedroid.data

import android.content.Context
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton
import org.json.JSONObject

/**
 * Which of the account's keys this phone encrypts to (`core::trust`): the
 * fingerprints of keys it trusts, kept on the phone where the server, and
 * anyone holding only the master password, cannot add to them.
 */
@Singleton
class TrustedKeys @Inject constructor(@ApplicationContext context: Context) {
    private val prefs = context.getSharedPreferences("ragewarden.trust", Context.MODE_PRIVATE)

    /** The stored `core::trust::TrustedKeys` JSON, empty before first sight. */
    @Synchronized
    fun state(accountId: String): ByteArray =
        prefs.getString(key(accountId), null)?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)

    @Synchronized
    fun save(accountId: String, state: JSONObject) {
        val encoded = state.toString()
        val k = key(accountId)
        if (prefs.getString(k, null) == encoded) return
        prefs.edit().putString(k, encoded).commit()
    }

    /** Trusts one key on this phone. */
    @Synchronized
    fun approve(accountId: String, fingerprint: String) {
        val cur = String(state(accountId), Charsets.UTF_8).takeIf { it.isNotEmpty() }?.let(::JSONObject)
            ?: JSONObject().put("initialized", false)
        val list = cur.optJSONArray("trusted") ?: org.json.JSONArray()
        if ((0 until list.length()).none { list.optString(it) == fingerprint }) list.put(fingerprint)
        save(accountId, cur.put("trusted", list))
    }

    /** Locally persisted monotonic revoked key fingerprints as a JSON array. */
    @Synchronized
    fun revokedFingerprintsJson(accountId: String): ByteArray {
        val raw = prefs.getString(key(accountId), null) ?: return "[]".toByteArray(Charsets.UTF_8)
        val arr = runCatching { JSONObject(raw).optJSONArray("revoked") }.getOrNull()
            ?: return "[]".toByteArray(Charsets.UTF_8)
        return arr.toString().toByteArray(Charsets.UTF_8)
    }

    @Synchronized
    fun clear(accountId: String) {
        prefs.edit().remove(key(accountId)).commit()
    }

    private fun key(accountId: String) = "trusted:$accountId"
}
