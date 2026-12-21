package ragewarden.ragedroid.ui

import android.content.Context
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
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
import ragewarden.ragedroid.model.VaultItem
import ragewarden.ragedroid.ui.screens.VaultListScreen
import ragewarden.ragedroid.ui.theme.RageTheme

/** Items this device cannot open are tagged, and the list offers the phrase import up front. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], qualifiers = "+w411dp-h891dp")
class NotHereTest {
    @get:Rule
    val composeRule = createComposeRule()

    private val context: Context get() = ApplicationProvider.getApplicationContext()

    private fun item(id: String) = VaultItem(
        id = id, name = "Item $id", username = "", site = "", folder = "All", rage = true,
        recipients = persistentListOf("webauthn-prf-v1:abc"), password = "", lastUsed = "", history = 0,
    )

    @Test
    fun items_wrapped_elsewhere_are_tagged_and_the_banner_opens_the_import() {
        var imports = 0
        composeRule.setContent {
            RageTheme {
                VaultListScreen(
                    items = persistentListOf(item("a"), item("b")),
                    folders = persistentListOf("All"),
                    onOpen = {},
                    onSettings = {},
                    notHereIds = setOf("a"),
                    onImportPhrase = { imports++ },
                )
            }
        }
        composeRule.onNodeWithContentDescription(context.getString(R.string.not_here)).assertExists()
        composeRule.onNodeWithText(context.resources.getString(R.string.cant_open_here_banner, 1)).assertExists()
        composeRule.onNodeWithTag("not-here-banner").performClick()
        assertEquals(1, imports)
    }

    @Test
    fun no_banner_when_everything_opens_here() {
        composeRule.setContent {
            RageTheme {
                VaultListScreen(
                    items = persistentListOf(item("a")),
                    folders = persistentListOf("All"),
                    onOpen = {},
                    onSettings = {},
                )
            }
        }
        composeRule.onNodeWithTag("not-here-banner").assertDoesNotExist()
        composeRule.onNodeWithContentDescription(context.getString(R.string.not_here)).assertDoesNotExist()
    }
}
