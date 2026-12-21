package ragewarden.ragedroid.ui

import android.content.Context
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ApplicationProvider
import kotlinx.collections.immutable.persistentListOf
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import ragewarden.ragedroid.R
import ragewarden.ragedroid.data.BitwardenVaultRepository.PendingKey
import ragewarden.ragedroid.ui.screens.KeyApprovalScreen
import ragewarden.ragedroid.ui.screens.VaultListScreen
import ragewarden.ragedroid.ui.theme.RageTheme

/** A key added to the account is announced and shown with what is needed to judge it. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], qualifiers = "+w411dp-h891dp")
class PendingKeysTest {
    @get:Rule
    val composeRule = createComposeRule()

    private val context: Context get() = ApplicationProvider.getApplicationContext()

    @Test
    fun the_vault_announces_pending_keys_and_opens_the_review() {
        var reviews = 0
        composeRule.setContent {
            RageTheme {
                VaultListScreen(
                    items = persistentListOf(),
                    folders = persistentListOf("All"),
                    onOpen = {},
                    onSettings = {},
                    pendingKeys = 2,
                    onReviewKeys = { reviews++ },
                )
            }
        }
        composeRule.onNodeWithText(context.resources.getString(R.string.pending_keys_banner, 2)).assertExists()
        composeRule.onNodeWithTag("pending-keys-banner").performClick()
        assertEquals(1, reviews)
    }

    @Test
    fun no_banner_when_every_key_is_approved() {
        composeRule.setContent {
            RageTheme {
                VaultListScreen(items = persistentListOf(), folders = persistentListOf("All"), onOpen = {}, onSettings = {})
            }
        }
        composeRule.onNodeWithTag("pending-keys-banner").assertDoesNotExist()
    }

    @Test
    fun a_pending_key_shows_its_device_and_fingerprint_with_approve_and_reject() {
        val key = PendingKey(
            id = "k1",
            kind = "DevicePq",
            displayName = "Pixel 8",
            deviceLabel = "PQ key",
            createdAt = 0,
            fingerprint = "0123456789abcdef0123456789abcdef",
        )
        composeRule.setContent { RageTheme { KeyApprovalScreen(onBack = {}, repo = null, initial = listOf(key)) } }
        composeRule.onNodeWithText("Pixel 8 · PQ key").assertExists()
        composeRule.onNodeWithText("0123 4567 89ab cdef 0123", substring = true).assertExists()
        composeRule.onNodeWithTag("approve-k1").assertExists()
        composeRule.onNodeWithTag("reject-k1").performClick()
        composeRule.onNodeWithText(context.getString(R.string.key_will_be_revoked, "Pixel 8")).assertExists()
    }

    @Test
    fun an_empty_review_says_every_key_is_approved() {
        composeRule.setContent { RageTheme { KeyApprovalScreen(onBack = {}, repo = null, initial = emptyList()) } }
        composeRule.onNodeWithTag("no-pending-keys").assertExists()
    }
}
