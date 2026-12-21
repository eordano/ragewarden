package ragewarden.ragedroid

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.test.core.app.ApplicationProvider
import com.github.takahirom.roborazzi.RoborazziOptions
import com.github.takahirom.roborazzi.captureRoboImage
import kotlinx.collections.immutable.persistentListOf
import kotlinx.collections.immutable.persistentMapOf
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import ragewarden.ragedroid.data.BitwardenVaultRepository
import ragewarden.ragedroid.data.Clipboard
import ragewarden.ragedroid.data.KdfSummary
import ragewarden.ragedroid.data.audit.AuditAction
import ragewarden.ragedroid.data.audit.AuditEntry
import ragewarden.ragedroid.data.audit.AuditResult
import ragewarden.ragedroid.model.Recipient
import ragewarden.ragedroid.model.RecipientKind
import ragewarden.ragedroid.model.VaultItem
import ragewarden.ragedroid.model.VaultItemKind
import ragewarden.ragedroid.ui.LocalLiveRecipients
import ragewarden.ragedroid.ui.components.AppBar
import ragewarden.ragedroid.ui.components.IconBtn
import ragewarden.ragedroid.ui.screens.AccountScreen
import ragewarden.ragedroid.ui.screens.AddItemKind
import ragewarden.ragedroid.ui.screens.AddItemScreen
import ragewarden.ragedroid.ui.screens.AddItemTypePickerScreen
import ragewarden.ragedroid.ui.screens.AuditLogScreen
import ragewarden.ragedroid.ui.screens.BackupPubkeyImportPhase
import ragewarden.ragedroid.ui.screens.EditItemScreen
import ragewarden.ragedroid.ui.screens.FolderEditScreen
import ragewarden.ragedroid.ui.screens.FolderEntry
import ragewarden.ragedroid.ui.screens.FoldersScreen
import ragewarden.ragedroid.ui.screens.HistoryChange
import ragewarden.ragedroid.ui.screens.HistoryRevision
import ragewarden.ragedroid.ui.screens.ItemDetailScreen
import ragewarden.ragedroid.ui.screens.ItemHistoryScreen
import ragewarden.ragedroid.ui.screens.KeyApprovalScreen
import ragewarden.ragedroid.ui.screens.KindDetailScreen
import ragewarden.ragedroid.ui.screens.LockScreen
import ragewarden.ragedroid.ui.screens.PairDeviceScreen
import ragewarden.ragedroid.ui.screens.PairTab
import ragewarden.ragedroid.ui.screens.RecipientRow
import ragewarden.ragedroid.ui.screens.RecipientRowCard
import ragewarden.ragedroid.ui.screens.RecoverFromPhraseScreen
import ragewarden.ragedroid.ui.screens.ReversePairingVerifiedCard
import ragewarden.ragedroid.ui.screens.SearchScreen
import ragewarden.ragedroid.ui.screens.SettingsScreen
import ragewarden.ragedroid.ui.screens.TapFailureKind
import ragewarden.ragedroid.ui.screens.TapFailureScreen
import ragewarden.ragedroid.ui.screens.TokenExpiredScreen
import ragewarden.ragedroid.ui.screens.VaultListScreen
import ragewarden.ragedroid.ui.screens.WelcomeStep
import ragewarden.ragedroid.ui.theme.RageTheme
import ragewarden.ragedroid.ui.theme.RageType
import ragewarden.ragedroid.ui.theme.rageColors

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [33], qualifiers = "+w411dp-h891dp-xhdpi")
class FigmaBoardSnapshots {

    @get:Rule
    val composeRule = createComposeRule()

    private val outDir: String = System.getenv("FIGMA_ANDROID_SHOTS")
        ?: "../design/figma/shots/ragedroid"

    private val roboOptions: RoborazziOptions = RoborazziOptions(
        recordOptions = RoborazziOptions.RecordOptions(resizeScale = 1.0),
    )

    @Before
    fun onlyWhenExporting() {
        assumeTrue(
            "Skipped during normal unit tests; run with FIGMA_EXPORT=1",
            System.getenv("FIGMA_EXPORT") == "1",
        )
    }

    private val descPhone = "mlkem1024x25519-sha512:demo-phone-key"
    private val descYubi = "fido2-hmac:demo-yubikey"
    private val descPaper = "mlkem1024x25519-sha512:demo-paper-backup"

    private val demoRecipients = persistentListOf(
        Recipient(
            id = "rcpt-phone",
            kind = RecipientKind.DevicePq,
            name = "This phone",
            serial = "PIXEL-10-PRO",
            fingerprint = "7b:2e:19:fa:88:c3:01:d2",
            enrolled = "Today",
            lastUsed = "Just now",
            coverage = 5,
            descriptors = persistentListOf(descPhone),
        ),
        Recipient(
            id = "rcpt-yk",
            kind = RecipientKind.YubiKey,
            name = "YubiKey 5C NFC",
            serial = "13371337",
            fingerprint = "ab:cd:ef:01:23:45:67:89",
            enrolled = "14d ago",
            lastUsed = "5m ago",
            slot = "PIV 95",
            firmware = "5.7.1",
            coverage = 4,
            descriptors = persistentListOf(descYubi),
        ),
        Recipient(
            id = "rcpt-paper",
            kind = RecipientKind.Recovery,
            name = "Paper backup",
            serial = "24 WORDS",
            fingerprint = "e1:03:44:ab:91:cd:20:f5",
            enrolled = "14d ago",
            lastUsed = "Never",
            coverage = 5,
            descriptors = persistentListOf(descPaper),
        ),
    )

    private val loginItem = VaultItem(
        id = "i-1",
        name = "Stripe Dashboard",
        username = "maya@feldspar.fm",
        site = "dashboard.stripe.com",
        folder = "Work",
        rage = true,
        recipients = persistentListOf(descPhone, descYubi, descPaper),
        password = "********",
        totpSeed = null,
        lastUsed = "2m ago",
        history = 7,
        favorite = true,
        protectedFields = persistentListOf("password", "totp"),
        revision = "2026-12-03T18:10:00Z",
    )

    private val cardItem = VaultItem(
        id = "i-3",
        name = "Amex Corporate",
        username = "Maya Voss",
        site = "",
        folder = "Finance",
        rage = true,
        recipients = persistentListOf(descPhone, descPaper),
        password = "",
        lastUsed = "3d ago",
        history = 2,
        kind = VaultItemKind.Card,
        cardholder = "Maya Voss",
        brand = "Amex",
        expiry = "09 / 2029",
        block = persistentMapOf(
            "cardholderName" to "Maya Voss",
            "brand" to "Amex",
            "expMonth" to "09",
            "expYear" to "2029",
        ),
        protectedFields = persistentListOf("number", "code"),
    )

    private val sshItem = VaultItem(
        id = "i-4",
        name = "prod-ed25519",
        username = "ops@feldspar.fm",
        site = "",
        folder = "Infra",
        rage = true,
        recipients = persistentListOf(descPhone, descYubi),
        password = "",
        lastUsed = "1d ago",
        history = 1,
        kind = VaultItemKind.SshKey,
        keyType = "Ed25519",
        fingerprint = "SHA256:k8vQ2pL9xN4mR7wT1zY6bF3cD5hJ0sA",
        publicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMayaFeldsparProdKey ops@feldspar.fm",
        block = persistentMapOf(
            "publicKey" to "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMayaFeldsparProdKey ops@feldspar.fm",
            "keyFingerprint" to "SHA256:k8vQ2pL9xN4mR7wT1zY6bF3cD5hJ0sA",
        ),
        protectedFields = persistentListOf("privateKey"),
    )

    private val noteItem = VaultItem(
        id = "i-6",
        name = "Cold Storage Seed",
        username = "",
        site = "",
        folder = "Finance",
        rage = true,
        recipients = persistentListOf(descPaper),
        password = "",
        notes = "Stored offline in vault.",
        lastUsed = "14d ago",
        history = 1,
        kind = VaultItemKind.Note,
        protectedFields = persistentListOf("notes"),
    )

    private val demoItems = persistentListOf(
        loginItem,
        VaultItem(
            id = "i-2",
            name = "GitHub",
            username = "maya-voss",
            site = "github.com",
            folder = "Work",
            rage = true,
            recipients = persistentListOf(descPhone, descYubi),
            password = "********",
            lastUsed = "Yesterday",
            history = 3,
            protectedFields = persistentListOf("password"),
        ),
        cardItem,
        sshItem,
        VaultItem(
            id = "i-5",
            name = "Legacy Forum",
            username = "mvoss",
            site = "forum.example.org",
            folder = "Personal",
            rage = false,
            recipients = persistentListOf(),
            password = "plain-password",
            lastUsed = "Last month",
            history = 0,
        ),
        noteItem,
    )

    private val demoFolders = persistentListOf("All", "Work", "Finance", "Infra", "Personal")

    private val demoPendingKeys = listOf(
        BitwardenVaultRepository.PendingKey(
            id = "r-new",
            kind = "Software",
            displayName = "ThinkPad · rageterm",
            deviceLabel = "ThinkPad X1",
            createdAt = 1796500000L,
            fingerprint = "c31f99a20b48e110c31f99a20b48e110c31f99a20b48e110c31f99a20b48e110",
        ),
    )

    private val demoNonce = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI"

    private val demoLocalPairing = BitwardenVaultRepository.LocalPairingInfo(
        entryId = "rcpt-phone",
        displayName = "This phone",
        deviceLabel = "Pixel 10 Pro",
        kind = RecipientKind.DevicePq,
        fingerprint = "7b2e19fa88c301d27b2e19fa88c301d27b2e19fa88c301d27b2e19fa88c301d2",
        shortSas = "7B2E · 19FA",
        pairingUri = "rw-pair://v1?id=rcpt-phone&fp=7b2e19fa88c301d27b2e19fa88c301d27b2e19fa88c301d27b2e19fa88c301d2&name=Pixel+10+Pro",
        qrPairingUri = "rw-pair://v1?id=rcpt-phone&fp=7b2e19fa88c301d27b2e19fa88c301d27b2e19fa88c301d27b2e19fa88c301d2&name=Pixel+10+Pro&n=$demoNonce",
        nonce = demoNonce,
    )

    private fun stubClipboard(): Clipboard = Clipboard(
        context = ApplicationProvider.getApplicationContext(),
    )

    private fun captureBothThemes(
        slug: String,
        afterSettle: (() -> Unit)? = null,
        content: @Composable () -> Unit,
    ) {
        val darkState = mutableStateOf(false)
        composeRule.setContent {
            RageTheme(darkTheme = darkState.value) {
                CompositionLocalProvider(LocalLiveRecipients provides demoRecipients) {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(rageColors.background),
                    ) {
                        content()
                    }
                }
            }
        }
        composeRule.waitForIdle()
        afterSettle?.invoke()
        composeRule.waitForIdle()
        composeRule.onRoot().captureRoboImage(
            filePath = "$outDir/$slug-light.png",
            roborazziOptions = roboOptions,
        )
        darkState.value = true
        composeRule.waitForIdle()
        composeRule.onRoot().captureRoboImage(
            filePath = "$outDir/$slug-dark.png",
            roborazziOptions = roboOptions,
        )
    }

    @Test fun s01_welcome() = captureBothThemes("01-welcome") {
        WelcomeStep(onBegin = {})
    }

    @Test fun s02_lock() = captureBothThemes("02-lock") {
        LockScreen(onUnlock = {}, onSignOut = {})
    }

    @Test fun s03_tokenExpired() = captureBothThemes("03-token-expired") {
        TokenExpiredScreen(onSignIn = {}, onLater = {})
    }

    @Test fun s04_vaultList() = captureBothThemes("04-vault-list") {
        VaultListScreen(
            items = demoItems,
            folders = demoFolders,
            onOpen = {},
            onSettings = {},
            pendingKeys = 1,
            notHereIds = setOf("i-6"),
        )
    }

    @Test fun s05_vaultEmpty() = captureBothThemes("05-vault-empty") {
        VaultListScreen(
            items = persistentListOf(),
            folders = persistentListOf("All"),
            onOpen = {},
            onSettings = {},
        )
    }

    @Test fun s06_search() = captureBothThemes("06-search") {
        SearchScreen(items = demoItems, onBack = {}, onOpen = {})
    }

    @Test fun s07_detailLogin() = captureBothThemes("07-detail-login") {
        ItemDetailScreen(
            item = loginItem,
            decryptPassword = { _, _, _, _ -> ByteArray(0) },
            clipboard = stubClipboard(),
            showToast = {},
            onBack = {},
            onEdit = {},
            onHistory = {},
            onRotate = { _ -> },
            onDelete = {},
        )
    }

    @Test fun s08_detailActionsSheet() = captureBothThemes(
        slug = "08-detail-actions-sheet",
        afterSettle = {
            composeRule.onNodeWithContentDescription("More actions").performClick()
        },
    ) {
        ItemDetailScreen(
            item = loginItem,
            decryptPassword = { _, _, _, _ -> ByteArray(0) },
            clipboard = stubClipboard(),
            showToast = {},
            onBack = {},
            onEdit = {},
            onHistory = {},
            onRotate = { _ -> },
            onDelete = {},
        )
    }

    @Test fun s09_detailCard() = captureBothThemes("09-detail-card") {
        KindDetailScreen(
            item = cardItem,
            onBack = {},
            onEdit = {},
            clipboard = stubClipboard(),
            showToast = {},
        )
    }

    @Test fun s10_detailSshKey() = captureBothThemes("10-detail-ssh") {
        KindDetailScreen(
            item = sshItem,
            onBack = {},
            onEdit = {},
            clipboard = stubClipboard(),
            showToast = {},
        )
    }

    @Test fun s11_detailNote() = captureBothThemes("11-detail-note") {
        KindDetailScreen(
            item = noteItem,
            onBack = {},
            onEdit = {},
            clipboard = stubClipboard(),
            showToast = {},
        )
    }

    @Test fun s12_itemHistory() = captureBothThemes("12-item-history") {
        ItemHistoryScreen(
            item = loginItem,
            onBack = {},
            entries = persistentListOf(
                HistoryRevision(
                    id = "rev-3",
                    when_ = "3 days ago",
                    by = "Pixel 10 Pro",
                    current = true,
                    changes = persistentListOf(
                        HistoryChange("Password", "Rotated to 3 keys"),
                        HistoryChange("TOTP seed", "Protected"),
                    ),
                ),
                HistoryRevision(
                    id = "rev-2",
                    when_ = "21 days ago",
                    by = "Chrome · Linux",
                    current = false,
                    changes = persistentListOf(HistoryChange("Created", "Initial save")),
                ),
            ),
        )
    }

    @Test fun s13_addTypePicker() = captureBothThemes("13-add-type-picker") {
        AddItemTypePickerScreen(onBack = {}, onPick = {})
    }

    @Test fun s14_addLogin() = captureBothThemes("14-add-login") {
        AddItemScreen(
            itemKind = AddItemKind.Login,
            repo = null,
            onBack = {},
            onSave = { _, _ -> },
        )
    }

    @Test fun s15_editLogin() = captureBothThemes("15-edit-login") {
        EditItemScreen(
            item = loginItem,
            onCancel = {},
            onSave = {},
            decryptCurrent = { null },
        )
    }

    @Test fun s16_pairScan() = captureBothThemes("16-pair-scan") {
        PairDeviceScreen(
            onBack = {},
            repo = null,
            initialTab = PairTab.ScanPair,
            initialPending = demoPendingKeys,
            initialLocalInfo = demoLocalPairing,
        )
    }

    @Test fun s17_pairShowQr() = captureBothThemes("17-pair-show-qr") {
        PairDeviceScreen(
            onBack = {},
            repo = null,
            initialTab = PairTab.ShowQr,
            initialPending = demoPendingKeys,
            initialLocalInfo = demoLocalPairing,
        )
    }

    @Test fun s17b_pairOneScanVerified() = captureBothThemes("17b-pair-1scan-verified") {
        Column(modifier = Modifier.fillMaxSize().background(rageColors.background)) {
            AppBar(
                title = "Pair device",
                leading = {
                    IconBtn(
                        icon = Icons.AutoMirrored.Outlined.ArrowBack,
                        contentDescription = "Back",
                        onClick = {},
                    )
                },
            )
            Box(modifier = Modifier.padding(horizontal = 18.dp, vertical = 14.dp)) {
                ReversePairingVerifiedCard(
                    matched = demoPendingKeys.first(),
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
    }

    @Test fun s18_keyApproval() = captureBothThemes("18-key-approval") {
        KeyApprovalScreen(
            onBack = {},
            repo = null,
            initial = demoPendingKeys,
        )
    }

    @Test fun s19_recipientsList() = captureBothThemes("19-recipients") {
        val rows = listOf(
            RecipientRow(
                id = "rcpt-phone",
                kind = RecipientKind.DevicePq,
                displayName = "This phone",
                deviceLabel = "Pixel 10 Pro",
                fingerprint = "7b:2e:19:fa:88:c3:01:d2",
                local = true,
            ),
            RecipientRow(
                id = "rcpt-yk",
                kind = RecipientKind.YubiKey,
                displayName = "YubiKey 5C NFC",
                deviceLabel = "Maya's main key",
                fingerprint = "ab:cd:ef:01:23:45:67:89",
                local = false,
            ),
            RecipientRow(
                id = "rcpt-paper",
                kind = RecipientKind.Recovery,
                displayName = "Paper backup",
                deviceLabel = "Safe deposit box",
                fingerprint = "e1:03:44:ab:91:cd:20:f5",
                local = false,
            ),
        )
        Column(modifier = Modifier.fillMaxSize().background(rageColors.background)) {
            AppBar(
                title = "Keys",
                leading = {
                    IconBtn(
                        icon = Icons.AutoMirrored.Outlined.ArrowBack,
                        contentDescription = "Back",
                        onClick = {},
                    )
                },
            )
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 18.dp, vertical = 12.dp),
            ) {
                item("intro") {
                    Text(
                        text = "All account keys. Removing one updates the registry; future encrypts won't include it.",
                        style = RageType.body.copy(fontSize = 13.5.sp, lineHeight = 20.sp),
                        color = rageColors.fgSecondary,
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                }
                items(rows.size) { i ->
                    RecipientRowCard(row = rows[i], enabled = true, onRemove = {})
                    Spacer(modifier = Modifier.height(8.dp))
                }
            }
        }
    }

    @Test fun s20_importBackupPubkey() = captureBothThemes("20-import-backup-pubkey") {
        Column(modifier = Modifier.fillMaxSize().background(rageColors.background)) {
            AppBar(
                title = "Backup public key",
                leading = {
                    IconBtn(
                        icon = Icons.AutoMirrored.Outlined.ArrowBack,
                        contentDescription = "Back",
                        onClick = {},
                    )
                },
            )
            BackupPubkeyImportPhase(
                validate = { null },
                onImport = { _, _ -> },
                onCancel = {},
            )
        }
    }

    @Test fun s21_recoverPhrase() = captureBothThemes("21-recover-phrase") {
        RecoverFromPhraseScreen(onBack = {}, repo = null)
    }

    @Test fun s22_settings() = captureBothThemes("22-settings") {
        SettingsScreen(
            items = demoItems,
            recipients = demoRecipients,
            email = "maya@feldspar.fm",
            server = "https://vault.feldspar.fm",
            activityCount = 14,
            folderCount = 4,
            initialDefaultRecipientIds = persistentListOf("rcpt-phone", "rcpt-yk", "rcpt-paper"),
            autofillOn = true,
            imeOn = false,
            onBack = {},
            onAccount = {},
            onAddRecipient = {},
            onOpenRecipient = {},
            onRecovery = {},
            onFolders = {},
            onOpenAuditLog = {},
            onSignOut = {},
        )
    }

    @Test fun s23_account() = captureBothThemes("23-account") {
        AccountScreen(
            email = "maya@feldspar.fm",
            server = "https://vault.feldspar.fm",
            accountId = "acct-feldspar-01",
            kdf = KdfSummary(KdfSummary.ARGON2ID, iterations = 3, memoryMib = 64, parallelism = 4),
            deviceName = "Pixel 10 Pro",
            onBack = {},
            onSignOut = {},
        )
    }

    @Test fun s24_folders() = captureBothThemes("24-folders") {
        FoldersScreen(
            folders = persistentListOf(
                FolderEntry("f-1", "Work", Color(0xFFC8552B), 2),
                FolderEntry("f-2", "Finance", Color(0xFF6B8E5A), 2),
                FolderEntry("f-3", "Infra", Color(0xFF3A6B8E), 1),
                FolderEntry("f-4", "Personal", Color(0xFFB57A2A), 1),
            ),
            onBack = {},
            onEdit = {},
            onNew = {},
        )
    }

    @Test fun s25_folderEdit() = captureBothThemes("25-folder-edit") {
        FolderEditScreen(
            existing = FolderEntry("f-1", "Work", Color(0xFFC8552B), 2),
            onBack = {},
            onSave = {},
            onDelete = {},
        )
    }

    @Test fun s26_auditLog() = captureBothThemes("26-audit-log") {
        AuditLogScreen(
            onBack = {},
            entries = persistentListOf(
                AuditEntry("a-1", "2m ago", "Today", AuditAction.Autofill, "Stripe Dashboard", "rcpt-phone", "dashboard.stripe.com"),
                AuditEntry("a-2", "30m ago", "Today", AuditAction.Copy, "GitHub", "rcpt-yk", "github.com", cleared = true),
                AuditEntry("a-3", "Yesterday", "This week", AuditAction.Rotate, "Amex Corporate", "rcpt-phone"),
                AuditEntry("a-4", "2d ago", "This week", AuditAction.Reveal, "Legacy Forum", result = AuditResult.Declined),
            ),
        )
    }

    @Test fun s27_tapFailure() = captureBothThemes("27-tap-failure") {
        TapFailureScreen(
            kind = TapFailureKind.WrongKey,
            item = loginItem,
            onRetry = {},
            onPick = {},
            onBack = {},
        )
    }
}
