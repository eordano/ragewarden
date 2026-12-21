package ragewarden.ragedroid.data

import java.io.File
import java.nio.file.Files
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class OfflineQueueTest {
    private val file = File(Files.createTempDirectory("oq").toFile(), "q.bin")

    private fun queue() = OfflineQueue(file, JcaKeys)

    private fun req(method: String, path: String, cipherId: String? = null, base: String? = null, offlineId: String? = null) =
        JSONObject().put("method", method).put("path", path).put("body", "{}").also { o ->
            cipherId?.let { o.put("cipherId", it) }
            base?.let { o.put("baseRevision", it) }
            offlineId?.let { o.put("offlineId", it) }
        }

    private fun firstReq(q: OfflineQueue) = q.pending().first().getJSONObject("req")

    @Test
    fun a_second_change_to_the_same_item_follows_the_first_instead_of_checking_its_revision() {
        val q = queue()
        q.append(null, JSONArray().put(req("PUT", "/ciphers/c1", "c1", "rev-1")), "edit")
        q.append(null, JSONArray().put(req("PUT", "/ciphers/c1", "c1", "rev-1")), "edit")
        val p = q.pending()
        assertEquals("rev-1", p[0].getJSONObject("req").optString("baseRevision"))
        assertFalse(p[1].getJSONObject("req").has("baseRevision"))
    }

    @Test
    fun the_queue_survives_a_restart_sealed() {
        queue().append(null, JSONArray().put(req("DELETE", "/ciphers/c1", "c1", "rev-1")), "delete")
        assertFalse(String(file.readBytes(), Charsets.ISO_8859_1).contains("/ciphers/c1"))
        val again = queue()
        assertTrue(again.hasPending())
        assertEquals("/ciphers/c1", firstReq(again).getString("path"))
    }

    @Test
    fun a_conflict_sets_aside_every_later_change_to_that_item_and_its_history() {
        val q = queue()
        q.append(null, JSONArray().put(req("PUT", "/ciphers/c1", "c1", "rev-1")), "edit")
        val history = JSONObject().put("cipherId", "c1").put("prior", "sealed").put("summary", "[]").put("deleted", false)
        q.append(history, JSONArray().put(req("PUT", "/ciphers/c1", "c1", "rev-1")), "edit")
        q.append(null, JSONArray().put(req("PUT", "/ciphers/c2", "c2", "rev-9")), "edit")
        q.setAside("conflict")
        assertEquals(1, q.pending().size)
        assertEquals("c2", firstReq(q).getString("cipherId"))
        assertEquals(3, q.conflicts().size)
        q.dismissConflicts()
        assertTrue(q.conflicts().isEmpty())
    }

    @Test
    fun a_failed_history_entry_holds_back_the_change_it_belongs_to() {
        val q = queue()
        val history = JSONObject().put("cipherId", "c1").put("prior", "sealed").put("summary", "[]").put("deleted", true)
        q.append(history, JSONArray().put(req("DELETE", "/ciphers/c1", "c1", "rev-1")), "delete")
        assertEquals("history", q.pending().first().getString("kind"))
        q.setAside("server returned 500")
        assertFalse(q.hasPending())
    }

    @Test
    fun ids_made_offline_become_the_servers_once_their_creation_is_sent() {
        val q = queue()
        q.append(null, JSONArray().put(req("POST", "/ciphers", offlineId = "offline-ab12")), "create")
        q.append(null, JSONArray().put(req("PUT", "/ciphers/offline-ab12", "offline-ab12")), "edit")
        q.sent(mapOf("offline-ab12" to "server-77"))
        val next = firstReq(q)
        assertEquals("/ciphers/server-77", next.getString("path"))
        assertEquals("server-77", next.getString("cipherId"))
        q.sent()
        assertFalse(q.hasPending())
        assertFalse(file.exists())
    }
}
