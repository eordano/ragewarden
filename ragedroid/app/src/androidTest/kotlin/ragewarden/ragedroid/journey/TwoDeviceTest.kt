package ragewarden.ragedroid.journey

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.compose.ui.test.ComposeTimeoutException
import androidx.core.content.ContextCompat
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
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import ragewarden.ragedroid.MainActivity
import ragewarden.ragedroid.data.VaultBridge

/**
 * The phone half of tests/journey/two-device.sh, run at the same time as the
 * browser half (ragemanifest/tests/playwright/tests/two-device.spec.ts) on one
 * account. Neither side is told when the other acts: each waits until the
 * server shows what the other did, then answers.
 *
 *  1. the browser registers the account with a passkey and a paper phrase;
 *     the phone signs in once that exists and enrols nothing;
 *  2. an item the browser saves appears on the phone;
 *  3. the phone saves an item (wrapped to the browser's keys); the browser
 *     opens it;
 *  4. a key nobody here made appears; the phone answers Not mine and the
 *     browser sees it revoked;
 *  5. a second key appears; the phone approves it, which trusts it on the
 *     phone only: the browser still asks, and approves it itself.
 */
@RunWith(AndroidJUnit4::class)
@LargeTest
class TwoDeviceTest {

    @get:Rule
    val compose = createAndroidComposeRule<MainActivity>()

    private val journal = Journal("two-device") { treeText() }

    private fun treeText(): String {
        compose.waitForIdle()
        return compose.onAllNodes(androidx.compose.ui.test.isRoot()).printToString(maxDepth = 100)
    }

    private val server get() = requireArg("journeyServer")
    private val email get() = requireArg("journeyEmail")
    private val password get() = requireArg("journeyPassword")

    /**
     * Events from the browser. two-device.sh forwards each `[event] NAME` line the
     * browser prints as a broadcast, and first leaves a marker file, so an event
     * sent before this receiver existed is still seen. Nothing here polls: a wait
     * blocks until the event arrives and then fails if the effect is missing.
     */
    private val seen = java.util.Collections.synchronizedSet(mutableSetOf<String>())
    private val lock = Object()
    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val name = intent.getStringExtra("name") ?: return
            synchronized(lock) { seen.add(name); lock.notifyAll() }
        }
    }

    @Before
    fun listen() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        ContextCompat.registerReceiver(ctx, receiver, IntentFilter(EVENT_ACTION), ContextCompat.RECEIVER_EXPORTED)
    }

    @After
    fun stopListening() {
        InstrumentationRegistry.getInstrumentation().targetContext.unregisterReceiver(receiver)
    }

    /** Blocks until the browser announces [name]. */
    private fun awaitBrowser(name: String, timeoutMs: Long = 600_000) {
        if (markerExists(name)) return
        val deadline = System.currentTimeMillis() + timeoutMs
        synchronized(lock) {
            while (name !in seen) {
                val left = deadline - System.currentTimeMillis()
                check(left > 0) { "the browser never announced '$name'" }
                lock.wait(left)
            }
        }
    }

    private fun markerExists(name: String): Boolean {
        val pfd = InstrumentationRegistry.getInstrumentation().uiAutomation
            .executeShellCommand("ls $EVENT_DIR/$name")
        val out = android.os.ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes().toString(Charsets.UTF_8) }
        return out.trim().endsWith(name)
    }

    /** Tells the browser this phone finished [name] (two-device.sh relays logcat). */
    private fun announce(name: String) = android.util.Log.i("RagewardenEvent", name)

    @Test
    fun thePhoneAndTheBrowserAnswerEachOther() {
        compose.waitForIdle()
        journal.step("wait for the browser to create the account and its keys") {
            awaitBrowser("account-ready")
        }
        signIn()

        journal.step("the browser's item arrives on the phone") {
            awaitBrowser("router-saved")
            refreshVault()
            check(has(BROWSER_ITEM)) { "the browser saved '$BROWSER_ITEM' but a sync does not show it" }
        }

        journal.step("save an item here, wrapped to the browser's keys") {
            compose.onNodeWithContentDescription("Add item").performClick()
            compose.onNodeWithText("Login").performClick()
            field("add-name").performTextReplacement(PHONE_ITEM)
            field("add-password").performTextReplacement(PHONE_SECRET)
            compose.onNodeWithText("Save").performClick()
            waitFor { has("Save anyway") }
            compose.onNodeWithText("Save anyway").performClick()
            waitFor(60_000) { !has("Save anyway") && !has("Save", substring = false) && has(PHONE_ITEM) }
        }
        announce("wifi-saved")

        journal.step("a key nobody here made appears: Not mine") {
            awaitBrowser("unknown-key-published")
            val unknown = pending(UNKNOWN_KEY)
            compose.onNodeWithTag("pending-keys-banner").performClick()
            waitFor { compose.onAllNodesWithTag("reject-$unknown").fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithTag("reject-$unknown").performClick()
            compose.onNodeWithTag("confirm-reject").performClick()
            waitFor(60_000) { compose.onAllNodesWithTag("no-pending-keys").fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithContentDescription("Back").performClick()
        }
        announce("unknown-rejected")

        journal.step("a second key appears: this one is approved here") {
            awaitBrowser("work-key-published")
            val work = pending(WORK_KEY)
            compose.onNodeWithTag("pending-keys-banner").performClick()
            waitFor { compose.onAllNodesWithTag("approve-$work").fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithTag("approve-$work").performClick()
            waitFor { compose.onAllNodesWithTag("no-pending-keys").fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithContentDescription("Back").performClick()
        }
        check(repo().pendingKeys().isEmpty()) { "a key is still pending on the phone" }
        announce("work-approved")

        journal.step("the browser finishes") {
            awaitBrowser("done")
        }
    }

    /** After the browser announced it, one refresh must show the pending key [name]; returns its id. */
    private fun pending(name: String): String {
        refreshVault()
        val id = repo().pendingKeys().firstOrNull { it.displayName == name }?.id
            ?: error("the browser published '$name' but the phone does not list it as pending")
        waitFor { compose.onAllNodesWithTag("pending-keys-banner").fetchSemanticsNodes().isNotEmpty() }
        return id
    }

    private fun has(text: String, substring: Boolean = true) = compose.onAllNodesWithText(text, substring = substring).fetchSemanticsNodes().isNotEmpty()

    private fun repo() = VaultBridge.repository() ?: error("no repository after sign-in")

    /** Syncs, then leaves the vault and comes back so it re-reads items and the key list. */
    private fun refreshVault() {
        runBlocking { repo().sync().getOrThrow() }
        compose.onNodeWithContentDescription("Settings").performClick()
        compose.waitForIdle()
        compose.onNodeWithContentDescription("Back").performClick()
        compose.waitForIdle()
    }

    private fun signIn() {
        journal.step("sign in to the browser's account") {
            compose.onNodeWithText("Begin setup").performClick()
            field("signin-server").performTextReplacement(server)
            field("signin-email").performTextReplacement(email)
            field("signin-password").performTextReplacement(password)
            compose.onNodeWithText("Sign in & continue").performClick()
            waitFor(120_000) { compose.onAllNodes(hasSetTextAction()).fetchSemanticsNodes().size != 3 }
            compose.onNodeWithText("Skip -- set up later").performClick()
            compose.onNodeWithText("Skip -- I'll add later").performClick()
            compose.onNodeWithText("Open vault").performClick()
            waitFor { has("items ·") }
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
            ?: error("instrumentation argument '$name' is missing; run tests/journey/two-device.sh")

    companion object {
        // two-device.spec.ts uses the same names.
        const val BROWSER_ITEM = "Router admin"
        const val PHONE_ITEM = "Home Wi-Fi"
        const val PHONE_SECRET = "correct-horse-wifi-2026"
        const val UNKNOWN_KEY = "Unknown laptop"
        const val WORK_KEY = "Work laptop"
        const val EVENT_ACTION = "ragewarden.journey.EVENT"
        const val EVENT_DIR = "/data/local/tmp/rwd-events"
    }
}
