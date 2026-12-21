package ragewarden.ragedroid.ui

import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import ragewarden.ragedroid.data.BitwardenVaultRepository.LocalPairingInfo
import ragewarden.ragedroid.data.BitwardenVaultRepository.PendingKey
import ragewarden.ragedroid.model.RecipientKind
import ragewarden.ragedroid.ui.screens.PairDeviceScreen
import ragewarden.ragedroid.ui.screens.PairTab
import ragewarden.ragedroid.ui.screens.ReversePairingVerifiedCard
import ragewarden.ragedroid.ui.theme.RageTheme

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], qualifiers = "+w411dp-h891dp")
class PairDeviceScreenTest {
    @get:Rule
    val composeRule = createComposeRule()

    private val fp = "0123456789abcdef".repeat(4)
    private val validNonce = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 0x42 })

    @Test
    fun show_qr_copies_nonce_free_uri_and_leaving_tab_clears_waiting_session() {
        val copyUri = "rw-pair://v1?id=phone-1&fp=$fp&name=Pixel%2010"
        val qrUri = "$copyUri&n=$validNonce"
        val info = LocalPairingInfo(
            entryId = "phone-1",
            displayName = "Pixel 10",
            deviceLabel = "Pixel 10 · PQ",
            kind = RecipientKind.DevicePq,
            fingerprint = fp,
            shortSas = "ABCD · 1234",
            pairingUri = copyUri,
            qrPairingUri = qrUri,
            nonce = validNonce,
        )

        var copiedText: String? = null
        composeRule.setContent {
            RageTheme {
                PairDeviceScreen(
                    onBack = {},
                    onCopy = { text, _ -> copiedText = text },
                    repo = null,
                    initialTab = PairTab.ShowQr,
                    initialPending = emptyList(),
                    initialLocalInfo = info,
                )
            }
        }

        composeRule.onNodeWithTag("pair-qr-waiting").assertExists()
        composeRule.onNodeWithTag("pair-copy-btn").performClick()
        assertEquals(copyUri, copiedText)
        assertFalse(copiedText.orEmpty().contains("&n="))

        // Leaving ShowQr clears the ephemeral nonce.
        composeRule.onNodeWithTag("pair-tab-scan").performClick()
        composeRule.onNodeWithTag("pair-tab-show").performClick()
        composeRule.onNodeWithTag("pair-qr-waiting").assertDoesNotExist()
    }

    @Test
    fun scan_pair_accepts_uri_with_valid_nonce_and_rejects_malformed_nonce() {
        val peer = PendingKey(
            id = "peer-1",
            kind = "DevicePq",
            displayName = "Laptop",
            deviceLabel = "ThinkPad",
            createdAt = 1L,
            fingerprint = fp,
        )
        composeRule.setContent {
            RageTheme {
                PairDeviceScreen(
                    onBack = {},
                    repo = null,
                    initialTab = PairTab.ScanPair,
                    initialPending = listOf(peer),
                )
            }
        }

        // Malformed nonce hard-fails.
        composeRule.onNodeWithTag("pair-paste-input")
            .performTextInput("rw-pair://v1?id=peer-1&fp=$fp&name=ThinkPad&n=bad")
        composeRule.onNodeWithTag("pair-verify-btn").performClick()
        composeRule.onNodeWithTag("pair-error").assertExists()
        composeRule.onNodeWithTag("pair-bridge-card").assertDoesNotExist()

        // Replace with valid 43-char nonce URI -> opens verified bridge card.
        composeRule.onNodeWithTag("pair-paste-input")
            .performTextReplacement("rw-pair://v1?id=peer-1&fp=$fp&name=ThinkPad&n=$validNonce")
        composeRule.onNodeWithTag("pair-verify-btn").performClick()
        composeRule.onNodeWithTag("pair-error").assertDoesNotExist()
        composeRule.onNodeWithTag("pair-bridge-card").assertExists()
        composeRule.onNodeWithTag("pair-bridge-sas").assertExists()
    }

    @Test
    fun reverse_verified_card_shows_display_name_short_fp_and_paired_both_ways_when_zero_items() {
        val peer = PendingKey(
            id = "peer-2",
            kind = "DevicePq",
            displayName = "Workstation",
            deviceLabel = "Arch · Chrome",
            createdAt = 2L,
            fingerprint = fp,
        )
        composeRule.setContent {
            RageTheme {
                ReversePairingVerifiedCard(
                    matched = peer,
                    readableCount = 0,
                    reverseSynced = false,
                    syncing = false,
                    syncDone = 0,
                    syncTotal = 0,
                    onSyncBack = {},
                    onDone = {},
                )
            }
        }

        composeRule.onNodeWithTag("pair-reverse-display-name").assertTextEquals("Workstation")
        composeRule.onNodeWithTag("pair-reverse-fingerprint").assertTextEquals(peer.shortFingerprint)
        composeRule.onNodeWithTag("pair-both-ways").assertExists()
        composeRule.onNodeWithText("Paired both ways!").assertExists()
        composeRule.onNodeWithTag("pair-sync-back-btn").assertDoesNotExist()
    }

    @Test
    fun reverse_verified_card_shows_sync_n_items_back_button_when_items_exist() {
        val peer = PendingKey(
            id = "peer-3",
            kind = "DevicePq",
            displayName = "Workstation",
            deviceLabel = "Arch · Chrome",
            createdAt = 3L,
            fingerprint = fp,
        )
        composeRule.setContent {
            RageTheme {
                ReversePairingVerifiedCard(
                    matched = peer,
                    readableCount = 5,
                    reverseSynced = false,
                    syncing = false,
                    syncDone = 0,
                    syncTotal = 0,
                    onSyncBack = {},
                    onDone = {},
                )
            }
        }

        composeRule.onNodeWithTag("pair-reverse-display-name").assertTextEquals("Workstation")
        composeRule.onNodeWithTag("pair-reverse-fingerprint").assertTextEquals(peer.shortFingerprint)
        composeRule.onNodeWithText("Sync 5 items back").assertExists()
        composeRule.onNodeWithTag("pair-sync-back-btn").assertExists()
        composeRule.onNodeWithTag("pair-both-ways").assertDoesNotExist()
    }
}
