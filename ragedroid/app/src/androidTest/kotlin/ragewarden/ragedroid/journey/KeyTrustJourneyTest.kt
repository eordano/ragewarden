package ragewarden.ragedroid.journey

import androidx.compose.ui.test.ComposeTimeoutException
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.printToString
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.LargeTest
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import ragewarden.ragedroid.MainActivity
import ragewarden.ragedroid.data.VaultBridge
import ragewarden.ragedroid.jni.RageNative

/**
 * A key someone else adds to the account is not trusted by this phone until
 * its user approves it here, and "Not mine" revokes one for the whole account.
 *
 * The "someone else" is a second sign-in to the same account made from this
 * test through the native client, with its own device id: the key reaches the
 * server exactly as one added by another device, or by anyone who knows the
 * master password, would. Everything this phone does is driven through its UI,
 * and the outcome is read back from the server, not from the screen.
 *
 * Run by tests/journey/run.sh (journeyServer, journeyEmail, journeyPassword).
 */
@RunWith(AndroidJUnit4::class)
@LargeTest
class KeyTrustJourneyTest {

    @get:Rule
    val compose = createAndroidComposeRule<MainActivity>()

    private val journal = Journal("key-trust") { treeText() }

    /** Every semantics root (a dialog is its own), settled. */
    private fun treeText(): String {
        compose.waitForIdle()
        return compose.onAllNodes(androidx.compose.ui.test.isRoot()).printToString(maxDepth = 100)
    }

    private val server get() = requireArg("journeyServer")
    private val email get() = requireArg("journeyEmail")
    private val password get() = requireArg("journeyPassword")

    @Test
    fun aKeyAddedElsewhereWaitsForApprovalAndNotMineRevokesIt() {
        compose.waitForIdle()
        signIn()

        // Another device signs in and adds a key to the account's key list.
        val other = RageNative.loginWithDevice(server, email, password, "key-trust-other", java.util.UUID.randomUUID().toString(), null, false)
        val laptop = addSoftwareKey(other, "Laptop (approved in this test)")

        journal.step("the vault announces one key waiting for approval") {
            refreshVault()
            waitFor { compose.onAllNodesWithTag("pending-keys-banner").fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithText("1 new keys on your account need your approval").assertExists()
        }
        journal.step("review it: name, device and fingerprint, then Approve") {
            compose.onNodeWithTag("pending-keys-banner").performClick()
            waitFor { compose.onAllNodesWithText("Laptop (approved in this test)", substring = true).fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithTag("approve-$laptop").performClick()
            waitFor { compose.onAllNodesWithTag("no-pending-keys").fetchSemanticsNodes().isNotEmpty() }
        }
        check(repo().pendingKeys().isEmpty()) { "the approved key is still pending" }

        val intruder = addSoftwareKey(other, "Pixel 8 · PQ key")
        journal.step("a second key appears; this time it is not ours") {
            compose.onNodeWithContentDescription("Back").performClick()
            refreshVault()
            waitFor { compose.onAllNodesWithTag("pending-keys-banner").fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithTag("pending-keys-banner").performClick()
            waitFor { compose.onAllNodesWithTag("reject-$intruder").fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithTag("reject-$intruder").performClick()
            compose.onNodeWithTag("confirm-reject").performClick()
            waitFor(60_000) { compose.onAllNodesWithTag("no-pending-keys").fetchSemanticsNodes().isNotEmpty() }
        }

        journal.step("the server's key list: the laptop stays, the intruder is revoked") {
            val doc = serverDocument(other)
            val ids = doc.getJSONArray("entries").let { a -> (0 until a.length()).map { a.getJSONObject(it).getString("id") } }
            check(laptop in ids) { "the approved key is gone from the server: $ids" }
            check(intruder !in ids) { "the rejected key is still listed: $ids" }
            val revoked = doc.optJSONArray("revoked") ?: JSONArray()
            check((0 until revoked.length()).any { revoked.getJSONObject(it).getString("id") == intruder }) {
                "no revocation recorded for the rejected key: $doc"
            }
        }

        journal.step("the other device cannot bring the revoked key back") {
            val entry = lastPublished ?: error("no entry kept")
            val out = JSONObject(String(RageNative.registryUpdate(other, null, JSONObject().put("publish", JSONArray().put(entry)).toString().toByteArray()), Charsets.UTF_8))
            check(out.getJSONArray("refused").length() == 1) { "a revoked key was published again: $out" }
        }
    }

    private var lastPublished: JSONObject? = null

    /** Publishes a fresh software key from the other device; returns its entry id. */
    private fun addSoftwareKey(session: ByteArray, name: String): String {
        val secret = RageNative.generateSoftwareIdentity()
        val pubkey = RageNative.recoveryPubkey(secret.toByteArray(Charsets.UTF_8))
        val id = java.util.UUID.randomUUID().toString()
        val entry = JSONObject()
            .put("id", id)
            .put("kind", "Software")
            .put("displayName", name)
            .put("deviceLabel", "another device")
            .put("createdAt", System.currentTimeMillis())
            .put("recoveryArmoredPubkey", pubkey)
        lastPublished = entry
        RageNative.registryUpdate(session, null, JSONObject().put("publish", JSONArray().put(entry)).toString().toByteArray())
        return id
    }

    private fun serverDocument(session: ByteArray): JSONObject =
        JSONObject(String(RageNative.registryUpdate(session, null, "{}".toByteArray()), Charsets.UTF_8)).getJSONObject("doc")

    private fun repo() = VaultBridge.repository() ?: error("no repository after sign-in")

    /** Syncs, then leaves the vault and comes back so it reads the key list again. */
    private fun refreshVault() {
        runBlocking { repo().sync().getOrThrow() }
        compose.onNodeWithContentDescription("Settings").performClick()
        compose.waitForIdle()
        compose.onNodeWithContentDescription("Back").performClick()
        compose.waitForIdle()
    }

    private fun signIn() {
        journal.step("sign in") {
            compose.onNodeWithText("Begin setup").performClick()
            field("signin-server").performTextReplacement(server)
            field("signin-email").performTextReplacement(email)
            field("signin-password").performTextReplacement(password)
            compose.onNodeWithText("Sign in & continue").performClick()
            waitFor(120_000) { compose.onAllNodes(hasSetTextAction()).fetchSemanticsNodes().size != 3 }
            compose.onNodeWithText("Skip -- set up later").performClick()
            compose.onNodeWithText("Skip -- I'll add later").performClick()
            compose.onNodeWithText("Open vault").performClick()
            waitFor { compose.onAllNodesWithText("items ·", substring = true).fetchSemanticsNodes().isNotEmpty() }
        }
    }

    private fun waitFor(timeout: Long = 30_000, cond: () -> Boolean) {
        try {
            compose.waitUntil(timeoutMillis = timeout, condition = cond)
        } catch (e: ComposeTimeoutException) {
            error("timed out after ${timeout}ms waiting for the screen to change")
        }
    }

    private fun field(tag: String) =
        compose.onNode(hasSetTextAction() and (hasTestTag(tag) or hasAnyAncestor(hasTestTag(tag))))

    private fun requireArg(name: String): String =
        InstrumentationRegistry.getArguments().getString(name)?.takeIf { it.isNotBlank() }
            ?: error("instrumentation argument '$name' is missing; run tests/journey/run.sh")
}
