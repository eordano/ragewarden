package ragewarden.ragedroid.ui

import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import ragewarden.ragedroid.R
import ragewarden.ragedroid.model.Recipient
import ragewarden.ragedroid.model.VaultItem
import ragewarden.ragedroid.ui.screens.RecipientDetailScreen
import ragewarden.ragedroid.ui.theme.RageTheme
import ragewarden.ragedroid.ui.theme.rageColors

/**
 * `RecipientDetailScreen`'s "CAN UNLOCK" list, its COVERAGE meter and its SOLE
 * badge -- the three surfaces that answer "what does this key actually open?"
 * before someone revokes it.
 *
 * Two separate comparisons on this screen tested a `Recipient.id` (UUID) against
 * an item's stanza descriptors (`RecipientDetailScreen.kt:84` for the list and
 * the count, `:336` for the SOLE badge). Neither namespace ever intersects the
 * other, so the list was permanently empty, coverage was permanently "0 of N",
 * and SOLE -- "revoking this makes the item unopenable" -- never once appeared.
 * The screen is not instantiated anywhere else in the repo, unit or
 * instrumented, so reverting either fix left every suite green.
 *
 * Rendering it on the JVM needs [EntryPointApplication] and
 * [installVaultBackend]; see `VaultBridgeHarness.kt` for why, and for what goes
 * wrong loudly rather than quietly if those stop working.
 *
 * Assertions are on existence in the semantics tree rather than on display:
 * ragedroid sets FLAG_SECURE, every capture of it is blank by design, and the
 * page is a tall scrolling column whose lower half is off-viewport at any
 * plausible device size.
 */
@RunWith(RobolectricTestRunner::class)
@Config(
    sdk = [33],
    qualifiers = "+w411dp-h891dp-night",
    application = EntryPointApplication::class,
)
class RecipientDetailCoverageTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val context: Context get() = ApplicationProvider.getApplicationContext()

    private val yubi = DescriptorFixture.yubiKey("Maya YubiKey", 0x07)
    private val spare = DescriptorFixture.yubiKey("Spare YubiKey", 0x21)
    private val box = DescriptorFixture.devicePq("Pixel PQ", "ragewarden-device-pq-fixture")

    @After
    fun clearBackend() {
        installVaultBackend(null)
    }

    private fun render(recipient: Recipient, vault: List<VaultItem>) {
        DescriptorFixture.assertNamespacesAreDisjoint(vault, listOf(yubi, spare, box))
        installVaultBackend(FakeVaultBackend(vault))
        composeRule.setContent {
            RageTheme(darkTheme = true) {
                Box(modifier = Modifier.fillMaxSize().background(rageColors.background)) {
                    RecipientDetailScreen(recipient = recipient, onBack = {})
                }
            }
        }
        composeRule.waitForIdle()
    }

    private fun openRevokeSheet() {
        composeRule.onNodeWithText(context.getString(R.string.revoke_this_recipient)).performScrollTo().performClick()
        composeRule.waitForIdle()
    }

    private fun assertSheetSays(fragment: String) {
        composeRule.onNodeWithText(fragment, substring = true).assertExists()
    }

    @Test
    fun the_items_a_key_can_open_are_listed_and_counted() {
        val covered = (1..7).map {
            DescriptorFixture.protectedItem("Covered Cipher $it", wrappedTo = listOf(yubi))
        }
        val elsewhere = (1..2).map {
            DescriptorFixture.protectedItem("Foreign Cipher $it", wrappedTo = listOf(box))
        }
        val vault = covered + elsewhere + listOf(DescriptorFixture.plainItem("Family WiFi"))
        render(yubi.ui, vault)

        composeRule.onNodeWithText(context.getString(R.string.items, 7)).assertExists()
        composeRule.onNodeWithText(context.getString(R.string.more, 1)).assertExists()
        composeRule.onNodeWithText(context.getString(R.string.of_protected_items, 9)).assertExists()

        covered.take(6).forEach { composeRule.onNodeWithText(it.name).assertExists() }
        elsewhere.forEach { composeRule.onNodeWithText(it.name).assertDoesNotExist() }
        composeRule.onNodeWithText("Family WiFi").assertDoesNotExist()

        composeRule.onNodeWithText(context.getString(R.string.no_item_is_protected_for_this))
            .assertDoesNotExist()

        openRevokeSheet()
        assertSheetSays(context.resources.getQuantityString(R.plurals.items_already_protected_with_it, 7, 7))
    }

    @Test
    fun the_sole_recipient_of_an_item_is_badged_as_such() {
        val solo = DescriptorFixture.protectedItem(
            "Solo Cipher",
            folder = "Work",
            wrappedTo = listOf(yubi),
        )
        val shared = DescriptorFixture.protectedItem(
            "Shared Cipher",
            folder = "Infra",
            wrappedTo = listOf(yubi, box),
        )
        render(yubi.ui, listOf(solo, shared))

        composeRule.onNodeWithText("Solo Cipher").assertExists()
        composeRule.onNodeWithText("Shared Cipher").assertExists()
        composeRule.onNodeWithText(context.getString(R.string.recipients, "Work", 1)).assertExists()
        composeRule.onNodeWithText(context.getString(R.string.recipients, "Infra", 2)).assertExists()

        composeRule.onAllNodesWithText(context.getString(R.string.sole)).assertCountEquals(1)

        composeRule.onNodeWithText(context.getString(R.string.this_recipient_can_decrypt_every_protected)).assertExists()
        openRevokeSheet()
        assertSheetSays(context.resources.getQuantityString(R.plurals.items_already_protected_with_it, 2, 2))
    }

    @Test
    fun a_key_that_opens_nothing_is_shown_as_covering_nothing() {
        val vault = listOf(
            DescriptorFixture.protectedItem("Solo Cipher", wrappedTo = listOf(yubi)),
            DescriptorFixture.protectedItem("Shared Cipher", wrappedTo = listOf(yubi, box)),
            DescriptorFixture.protectedItem("Foreign Cipher", wrappedTo = listOf(box)),
        )
        render(spare.ui, vault)

        composeRule.onAllNodesWithText(context.getString(R.string.no_items_use_this_key_yet)).assertCountEquals(2)
        composeRule.onNodeWithText(context.getString(R.string.of_protected_items, 3)).assertExists()
        composeRule.onAllNodesWithText(context.getString(R.string.sole)).assertCountEquals(0)
        composeRule.onNodeWithText("Solo Cipher").assertDoesNotExist()

        openRevokeSheet()
        assertSheetSays(context.resources.getQuantityString(R.plurals.items_already_protected_with_it, 0, 0))
    }

    @Test
    fun an_unnameable_key_reports_unknowable_coverage_not_zero() {
        val paper = DescriptorFixture.software("Paper recovery")
        val vault = listOf(
            DescriptorFixture.protectedItem("Solo Cipher", wrappedTo = listOf(yubi)),
            DescriptorFixture.protectedItem("Shared Cipher", wrappedTo = listOf(yubi, box)),
            DescriptorFixture.protectedItem("Foreign Cipher", wrappedTo = listOf(box)),
        )
        installVaultBackend(FakeVaultBackend(vault))
        composeRule.setContent {
            RageTheme(darkTheme = true) {
                Box(modifier = Modifier.fillMaxSize().background(rageColors.background)) {
                    RecipientDetailScreen(recipient = paper.ui, onBack = {})
                }
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithText(context.getString(R.string.items_protected_with_this_key_can)).assertExists()
        composeRule.onNodeWithText(context.getString(R.string.items_do_not_record_this_kind)).assertExists()
        composeRule.onNodeWithText(context.getString(R.string.no_item_is_protected_for_this))
            .assertDoesNotExist()

        openRevokeSheet()
        assertSheetSays(context.getString(R.string.items_already_protected_with_it))
        composeRule.onNodeWithText(
            context.resources.getQuantityString(R.plurals.items_already_protected_with_it, 0, 0),
            substring = true,
        ).assertDoesNotExist()
    }
}
