package ragewarden.ragedroid.ui.screens

import android.os.SystemClock
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Computer
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.HelpOutline
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Smartphone
import androidx.compose.material.icons.outlined.Sync
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ragewarden.ragedroid.R
import ragewarden.ragedroid.data.BitwardenVaultRepository
import ragewarden.ragedroid.data.BitwardenVaultRepository.LocalPairingInfo
import ragewarden.ragedroid.data.BitwardenVaultRepository.PendingKey
import ragewarden.ragedroid.data.PairingUriHelper
import ragewarden.ragedroid.data.VaultBridge
import ragewarden.ragedroid.ui.components.AppBar
import ragewarden.ragedroid.ui.components.AuditDetailsSheet
import ragewarden.ragedroid.ui.components.BackButton
import ragewarden.ragedroid.ui.components.ButtonVariant
import ragewarden.ragedroid.ui.components.Mono
import ragewarden.ragedroid.ui.components.QrCodeView
import ragewarden.ragedroid.ui.components.RageButton
import ragewarden.ragedroid.ui.findActivity
import ragewarden.ragedroid.ui.theme.RageType
import ragewarden.ragedroid.ui.theme.rageColors
import ragewarden.ragedroid.ui.uiString

enum class PairTab { ScanPair, ShowQr }

private const val PAIR_SESSION_TTL_MS = 300_000L
private const val PAIR_POLL_INTERVAL_MS = 2_500L

@Composable
fun PairDeviceScreen(
    onBack: () -> Unit,
    onCopy: (String, String) -> Unit = { _, _ -> },
    onToast: (String) -> Unit = {},
    repo: BitwardenVaultRepository? = VaultBridge.repository(),
    initialTab: PairTab = PairTab.ScanPair,
    initialPending: List<PendingKey>? = null,
    initialLocalInfo: LocalPairingInfo? = null,
) {
    val c = rageColors
    val scope = rememberCoroutineScope()
    val localContext = LocalContext.current
    val activity = (LocalActivity.current ?: localContext.findActivity()) as? FragmentActivity

    var tab by remember { mutableStateOf(initialTab) }
    var pending by remember { mutableStateOf(initialPending.orEmpty()) }
    var localInfo by remember { mutableStateOf(initialLocalInfo) }
    var readableCount by remember { mutableIntStateOf(0) }
    var refreshTick by remember { mutableIntStateOf(0) }

    var pastedUri by remember { mutableStateOf("") }
    var parseError by remember { mutableStateOf<String?>(null) }
    var matchedKey by remember { mutableStateOf<PendingKey?>(null) }
    var verifiedByQr by remember { mutableStateOf(false) }
    var scannedNonce by remember { mutableStateOf<String?>(null) }
    var reverseMatchedKey by remember { mutableStateOf<PendingKey?>(null) }
    var reverseSynced by remember { mutableStateOf(false) }
    var qrExpired by remember { mutableStateOf(false) }

    var syncing by remember { mutableStateOf(false) }
    var syncDone by remember { mutableIntStateOf(0) }
    var syncTotal by remember { mutableIntStateOf(0) }
    var syncCompleteSummary by remember { mutableStateOf<String?>(null) }
    var confirmBlock by remember { mutableStateOf<PendingKey?>(null) }
    var auditTarget by remember { mutableStateOf<List<Pair<String, String>>?>(null) }

    LaunchedEffect(repo, refreshTick) {
        if (repo != null) {
            withContext(Dispatchers.IO) {
                if (initialPending == null || refreshTick > 0) {
                    runCatching { repo.sync() }
                    pending = repo.pendingKeys()
                }
                if (initialLocalInfo == null && localInfo == null) {
                    localInfo = runCatching { repo.localPairingInfo() }.getOrNull()
                }
                readableCount = repo.readableProtectedItems().size
            }
        }
    }

    LaunchedEffect(tab, localInfo?.nonce, repo) {
        val currentInfo = localInfo ?: return@LaunchedEffect
        val nonce = currentInfo.nonce ?: return@LaunchedEffect
        if (tab != PairTab.ShowQr) return@LaunchedEffect
        val r = repo ?: return@LaunchedEffect
        val startedMono = SystemClock.elapsedRealtime()
        try {
            while (true) {
                val elapsed = SystemClock.elapsedRealtime() - startedMono
                if (elapsed > PAIR_SESSION_TTL_MS) {
                    localInfo = localInfo?.copy(
                        nonce = null,
                        qrPairingUri = localInfo?.pairingUri.orEmpty(),
                    )
                    qrExpired = true
                    break
                }
                val matched = runCatching {
                    r.pollPairingAck(currentInfo.entryId, currentInfo.fingerprint, nonce)
                }.getOrElse { e ->
                    if (e is CancellationException) throw e
                    null
                }
                if (matched != null) {
                    localInfo = localInfo?.copy(
                        nonce = null,
                        qrPairingUri = localInfo?.pairingUri.orEmpty(),
                    )
                    qrExpired = false
                    reverseSynced = false
                    reverseMatchedKey = matched
                    pending = pending.filterNot { it.id == matched.id }
                    break
                }
                delay(PAIR_POLL_INTERVAL_MS)
            }
        } catch (e: CancellationException) {
            localInfo = localInfo?.copy(
                nonce = null,
                qrPairingUri = localInfo?.pairingUri.orEmpty(),
            )
            throw e
        }
    }

    fun handleUri(raw: String) {
        parseError = null
        syncCompleteSummary = null
        scannedNonce = null
        val parsed = PairingUriHelper.parse(raw).getOrElse { e ->
            parseError = e.message ?: uiString(R.string.pair_invalid_uri)
            return
        }
        val hit = pending.firstOrNull { PairingUriHelper.matchesPending(parsed, it) }
        if (hit == null) {
            parseError = uiString(R.string.pair_fingerprint_mismatch)
            return
        }
        matchedKey = hit
        verifiedByQr = true
        scannedNonce = parsed.nonce
        pastedUri = ""
    }

    val scanPrompt = stringResource(R.string.pair_scan_prompt)
    val scanner = rememberLauncherForActivityResult(ScanContract()) { result ->
        result.contents?.takeIf { it.isNotBlank() }?.let(::handleUri)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(c.background),
    ) {
        AppBar(
            title = stringResource(R.string.pair_device_title),
            leading = { BackButton(onBack) },
            trailing = {
                val info = localInfo
                val target = matchedKey
                val revTarget = reverseMatchedKey
                if ((tab == PairTab.ShowQr && (revTarget != null || info != null)) ||
                    (tab == PairTab.ScanPair && target != null)
                ) {
                    IconButton(
                        onClick = {
                            auditTarget = if (tab == PairTab.ShowQr && revTarget != null) {
                                listOf(
                                    uiString(R.string.audit_device) to revTarget.deviceLabel.ifBlank { revTarget.displayName },
                                    uiString(R.string.audit_algorithm) to revTarget.kind,
                                    uiString(R.string.audit_sas) to revTarget.shortSas,
                                    uiString(R.string.audit_fingerprint) to revTarget.fingerprint,
                                    uiString(R.string.audit_entry_id) to revTarget.id,
                                )
                            } else if (tab == PairTab.ShowQr && info != null) {
                                listOf(
                                    uiString(R.string.audit_device) to info.deviceLabel,
                                    uiString(R.string.audit_algorithm) to "mlkem1024x25519-sha512",
                                    uiString(R.string.audit_sas) to info.shortSas,
                                    uiString(R.string.audit_fingerprint) to info.fingerprint,
                                    uiString(R.string.audit_entry_id) to info.entryId,
                                )
                            } else if (target != null) {
                                listOf(
                                    uiString(R.string.audit_device) to target.deviceLabel.ifBlank { target.displayName },
                                    uiString(R.string.audit_algorithm) to target.kind,
                                    uiString(R.string.audit_sas) to target.shortSas,
                                    uiString(R.string.audit_fingerprint) to target.fingerprint,
                                    uiString(R.string.audit_entry_id) to target.id,
                                )
                            } else {
                                null
                            }
                        },
                        modifier = Modifier.testTag("pair-audit-btn"),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.HelpOutline,
                            contentDescription = stringResource(R.string.audit_details_cd),
                            tint = c.fgPrimary,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                }
            },
        )

        // Two clean tabs: Scan / Pair and Show QR
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(c.surfaceSunken)
                .border(1.dp, c.border, RoundedCornerShape(10.dp))
                .padding(3.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            PairTabButton(
                label = stringResource(R.string.pair_tab_scan),
                icon = Icons.Outlined.QrCodeScanner,
                selected = tab == PairTab.ScanPair,
                onClick = {
                    if (tab == PairTab.ShowQr) {
                        localInfo = localInfo?.copy(
                            nonce = null,
                            qrPairingUri = localInfo?.pairingUri.orEmpty(),
                        )
                    }
                    tab = PairTab.ScanPair
                    refreshTick++
                },
                modifier = Modifier.weight(1f).testTag("pair-tab-scan"),
            )
            PairTabButton(
                label = stringResource(R.string.pair_tab_show),
                icon = Icons.Outlined.QrCode2,
                selected = tab == PairTab.ShowQr,
                onClick = {
                    tab = PairTab.ShowQr
                    if (initialLocalInfo == null &&
                        repo != null &&
                        localInfo?.nonce == null &&
                        reverseMatchedKey == null
                    ) {
                        qrExpired = false
                        scope.launch {
                            val fresh = withContext(Dispatchers.IO) {
                                runCatching { repo.localPairingInfo() }.getOrNull()
                            }
                            if (fresh != null) {
                                localInfo = fresh
                            }
                        }
                    }
                },
                modifier = Modifier.weight(1f).testTag("pair-tab-show"),
            )
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            if (tab == PairTab.ScanPair) {
                val target = matchedKey
                if (target != null) {
                    // Verified pairing bridge card
                    PairingBridgeCard(
                        target = target,
                        verifiedByQr = verifiedByQr,
                        readableCount = readableCount,
                        syncing = syncing,
                        syncDone = syncDone,
                        syncTotal = syncTotal,
                        onPairAndSync = {
                            val r = repo ?: return@PairingBridgeCard
                            val act = activity ?: run {
                                onToast(uiString(R.string.pair_needs_activity))
                                return@PairingBridgeCard
                            }
                            val nonceToUse = scannedNonce
                            syncing = true
                            syncDone = 0
                            syncTotal = readableCount
                            scope.launch {
                                try {
                                    val result = r.pairAndSyncAll(
                                        target,
                                        act,
                                        scannedNonce = nonceToUse,
                                    ) { done, total ->
                                        syncDone = done
                                        syncTotal = total
                                    }
                                    scannedNonce = null
                                    result.onSuccess { res ->
                                        syncCompleteSummary = if (res.ackPublished) {
                                            uiString(
                                                R.string.pair_synced_bidirectional_summary,
                                                res.synced,
                                                res.total,
                                            )
                                        } else {
                                            uiString(
                                                R.string.pair_synced_summary,
                                                res.synced,
                                                res.total,
                                            )
                                        }
                                        onToast(syncCompleteSummary!!)
                                        matchedKey = null
                                        verifiedByQr = false
                                        refreshTick++
                                    }.onFailure { e ->
                                        onToast(e.message ?: e.toString())
                                    }
                                } finally {
                                    scannedNonce = null
                                    syncing = false
                                }
                            }
                        },
                        onBlock = { confirmBlock = target },
                        onReset = {
                            matchedKey = null
                            verifiedByQr = false
                            scannedNonce = null
                        },
                    )
                } else {
                    // Camera scan primary CTA
                    RageButton(
                        label = stringResource(R.string.pair_scan_qr),
                        icon = Icons.Outlined.QrCodeScanner,
                        fullWidth = true,
                        onClick = {
                            scanner.launch(
                                ScanOptions().apply {
                                    setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                                    setPrompt(scanPrompt)
                                    setBeepEnabled(false)
                                    setOrientationLocked(false)
                                },
                            )
                        },
                        modifier = Modifier.testTag("pair-scan-btn"),
                    )

                    // Paste fallback
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(c.surface, RoundedCornerShape(10.dp))
                            .border(1.dp, c.border, RoundedCornerShape(10.dp))
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedTextField(
                            value = pastedUri,
                            onValueChange = { pastedUri = it; parseError = null },
                            label = { Text(stringResource(R.string.pair_paste_label)) },
                            placeholder = { Text(stringResource(R.string.pair_uri_placeholder)) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().testTag("pair-paste-input"),
                        )
                        RageButton(
                            label = stringResource(R.string.pair_verify_code),
                            variant = ButtonVariant.Secondary,
                            fullWidth = true,
                            enabled = pastedUri.isNotBlank(),
                            onClick = { handleUri(pastedUri) },
                            modifier = Modifier.testTag("pair-verify-btn"),
                        )
                    }

                    parseError?.let { err ->
                        Text(
                            text = err,
                            style = RageType.caption,
                            color = c.danger,
                            modifier = Modifier.testTag("pair-error"),
                        )
                    }

                    syncCompleteSummary?.let { summary ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(c.surface, RoundedCornerShape(8.dp))
                                .border(1.dp, c.success, RoundedCornerShape(8.dp))
                                .padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.CheckCircle,
                                contentDescription = null,
                                tint = c.success,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(text = summary, style = RageType.body, color = c.fgEmphasis)
                        }
                    }

                    // Pending devices waiting in the registry
                    if (pending.isNotEmpty()) {
                        Text(
                            text = stringResource(R.string.pair_pending_heading, pending.size),
                            style = RageType.rowTitle,
                            color = c.fgEmphasis,
                        )
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(c.surface, RoundedCornerShape(10.dp))
                                .border(1.dp, c.border, RoundedCornerShape(10.dp)),
                        ) {
                            pending.forEachIndexed { idx, key ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            matchedKey = key
                                            verifiedByQr = false
                                            scannedNonce = null
                                        }
                                        .padding(horizontal = 14.dp, vertical = 12.dp)
                                        .testTag("pair-pending-${key.id}"),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Computer,
                                        contentDescription = null,
                                        tint = c.accent,
                                        modifier = Modifier.size(20.dp),
                                    )
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = key.deviceLabel.ifBlank { key.displayName },
                                            style = RageType.rowTitle,
                                            color = c.fgEmphasis,
                                        )
                                        Mono(
                                            text = key.shortSas,
                                            size = 12,
                                            color = c.fgSecondary,
                                        )
                                    }
                                    Text(
                                        text = stringResource(R.string.pair_select),
                                        style = RageType.button,
                                        color = c.accent,
                                    )
                                }
                                if (idx < pending.lastIndex) {
                                    Box(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(1.dp)
                                            .background(c.divider),
                                    )
                                }
                            }
                        }
                    } else {
                        Text(
                            text = stringResource(R.string.pair_no_pending),
                            style = RageType.caption,
                            color = c.fgSecondary,
                            modifier = Modifier.padding(top = 4.dp),
                        )
                    }
                }
            } else {
                // Show QR tab
                val revTarget = reverseMatchedKey
                val info = localInfo
                if (revTarget != null) {
                    ReversePairingVerifiedCard(
                        matched = revTarget,
                        readableCount = readableCount,
                        reverseSynced = reverseSynced,
                        syncing = syncing,
                        syncDone = syncDone,
                        syncTotal = syncTotal,
                        onSyncBack = {
                            val r = repo ?: return@ReversePairingVerifiedCard
                            val act = activity ?: run {
                                onToast(uiString(R.string.pair_needs_activity))
                                return@ReversePairingVerifiedCard
                            }
                            syncing = true
                            syncDone = 0
                            syncTotal = readableCount
                            scope.launch {
                                try {
                                    r.pairAndSyncAll(revTarget, act, scannedNonce = null) { done, total ->
                                        syncDone = done
                                        syncTotal = total
                                    }.onSuccess { res ->
                                        reverseSynced = true
                                        syncCompleteSummary = uiString(
                                            R.string.pair_synced_summary,
                                            res.synced,
                                            res.total,
                                        )
                                        onToast(uiString(R.string.pair_paired_both_ways))
                                        refreshTick++
                                    }.onFailure { e ->
                                        onToast(e.message ?: e.toString())
                                    }
                                } finally {
                                    syncing = false
                                }
                            }
                        },
                        onDone = onBack,
                    )
                } else if (info == null) {
                    Text(
                        text = stringResource(R.string.pair_no_local_key),
                        style = RageType.body,
                        color = c.fgSecondary,
                    )
                } else {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(c.surface, RoundedCornerShape(12.dp))
                            .border(1.dp, c.border, RoundedCornerShape(12.dp))
                            .padding(18.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        QrCodeView(
                            content = info.qrPairingUri,
                            size = 232.dp,
                            contentDescriptionText = stringResource(R.string.pair_my_qr_cd),
                        )
                        Mono(
                            text = info.shortSas,
                            size = 18,
                            color = c.fgEmphasis,
                            modifier = Modifier.testTag("pair-own-sas"),
                        )
                        Text(
                            text = info.deviceLabel,
                            style = RageType.caption,
                            color = c.fgSecondary,
                            textAlign = TextAlign.Center,
                        )
                        if (info.nonce != null) {
                            Text(
                                text = stringResource(R.string.pair_qr_waiting_scan),
                                style = RageType.caption,
                                color = c.accent,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.testTag("pair-qr-waiting"),
                            )
                        } else if (qrExpired) {
                            Text(
                                text = stringResource(R.string.pair_qr_expired),
                                style = RageType.caption,
                                color = c.fgSecondary,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.testTag("pair-qr-expired"),
                            )
                            if (initialLocalInfo == null && repo != null) {
                                RageButton(
                                    label = stringResource(R.string.pair_qr_refresh),
                                    icon = Icons.Outlined.Refresh,
                                    variant = ButtonVariant.Secondary,
                                    fullWidth = true,
                                    onClick = {
                                        qrExpired = false
                                        scope.launch {
                                            val fresh = withContext(Dispatchers.IO) {
                                                runCatching { repo.localPairingInfo() }.getOrNull()
                                            }
                                            if (fresh != null) {
                                                localInfo = fresh
                                            }
                                        }
                                    },
                                    modifier = Modifier.testTag("pair-qr-refresh-btn"),
                                )
                            }
                        }
                        RageButton(
                            label = stringResource(R.string.pair_copy_code),
                            icon = Icons.Outlined.ContentCopy,
                            variant = ButtonVariant.Secondary,
                            fullWidth = true,
                            onClick = {
                                onCopy(info.pairingUri, uiString(R.string.pair_code_copied))
                            },
                            modifier = Modifier.testTag("pair-copy-btn"),
                        )
                    }
                }
            }
        }
    }

    confirmBlock?.let { key ->
        AlertDialog(
            onDismissRequest = { confirmBlock = null },
            title = { Text(stringResource(R.string.pair_block)) },
            text = { Text(stringResource(R.string.key_will_be_revoked, key.deviceLabel.ifBlank { key.displayName })) },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmBlock = null
                        val r = repo ?: return@TextButton
                        syncing = true
                        scope.launch {
                            r.rejectKey(key)
                                .onSuccess {
                                    onToast(uiString(R.string.key_rejected))
                                    matchedKey = null
                                    verifiedByQr = false
                                    scannedNonce = null
                                    refreshTick++
                                }
                                .onFailure { e -> onToast(e.message ?: e.toString()) }
                            syncing = false
                        }
                    },
                    modifier = Modifier.testTag("pair-confirm-block"),
                ) { Text(stringResource(R.string.pair_block)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmBlock = null }) {
                    Text(stringResource(R.string.cancel))
                }
            },
        )
    }

    auditTarget?.let { rows ->
        AuditDetailsSheet(
            open = true,
            onDismiss = { auditTarget = null },
            rows = rows,
        )
    }
}

@Composable
internal fun ReversePairingVerifiedCard(
    matched: PendingKey,
    readableCount: Int,
    reverseSynced: Boolean,
    syncing: Boolean,
    syncDone: Int,
    syncTotal: Int,
    onSyncBack: () -> Unit,
    onDone: () -> Unit,
) {
    val c = rageColors
    val pairedBothWays = readableCount == 0 || reverseSynced

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(c.surface, RoundedCornerShape(12.dp))
            .border(1.dp, c.success, RoundedCornerShape(12.dp))
            .padding(18.dp)
            .testTag("pair-reverse-card"),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(
            imageVector = Icons.Outlined.CheckCircle,
            contentDescription = null,
            tint = c.success,
            modifier = Modifier.size(32.dp),
        )
        Text(
            text = stringResource(R.string.pair_verified_device_title),
            style = RageType.caption,
            color = c.success,
        )
        Text(
            text = matched.displayName,
            style = RageType.rowTitle,
            color = c.fgEmphasis,
            textAlign = TextAlign.Center,
            modifier = Modifier.testTag("pair-reverse-display-name"),
        )
        if (matched.deviceLabel.isNotBlank() && matched.deviceLabel != matched.displayName) {
            Text(
                text = matched.deviceLabel,
                style = RageType.caption,
                color = c.fgSecondary,
                textAlign = TextAlign.Center,
            )
        }
        Mono(
            text = matched.shortFingerprint,
            size = 13,
            color = c.fgPrimary,
            modifier = Modifier.testTag("pair-reverse-fingerprint"),
        )
        Mono(
            text = matched.shortSas,
            size = 14,
            color = c.fgSecondary,
            modifier = Modifier.testTag("pair-reverse-sas"),
        )

        if (syncing) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                if (syncTotal > 0) {
                    LinearProgressIndicator(
                        progress = { (syncDone.toFloat() / syncTotal.toFloat()).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth(),
                        color = c.accent,
                        trackColor = c.surfaceSunken,
                    )
                    Text(
                        text = stringResource(R.string.pair_syncing_progress, syncDone, syncTotal),
                        style = RageType.caption,
                        color = c.fgSecondary,
                    )
                } else {
                    LinearProgressIndicator(
                        modifier = Modifier.fillMaxWidth(),
                        color = c.accent,
                        trackColor = c.surfaceSunken,
                    )
                }
            }
        }

        if (pairedBothWays) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(c.surfaceSunken, RoundedCornerShape(8.dp))
                    .border(1.dp, c.success, RoundedCornerShape(8.dp))
                    .padding(12.dp)
                    .testTag("pair-both-ways"),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
            ) {
                Icon(
                    imageVector = Icons.Outlined.CheckCircle,
                    contentDescription = null,
                    tint = c.success,
                    modifier = Modifier.size(18.dp),
                )
                Text(
                    text = stringResource(R.string.pair_paired_both_ways),
                    style = RageType.rowTitle,
                    color = c.success,
                )
            }
            RageButton(
                label = stringResource(R.string.done),
                variant = ButtonVariant.Secondary,
                fullWidth = true,
                onClick = onDone,
                modifier = Modifier.testTag("pair-reverse-done-btn"),
            )
        } else {
            RageButton(
                label = stringResource(R.string.pair_sync_items_back, readableCount),
                icon = Icons.Outlined.Sync,
                enabled = !syncing,
                fullWidth = true,
                onClick = onSyncBack,
                modifier = Modifier.testTag("pair-sync-back-btn"),
            )
        }
    }
}

@Composable
private fun PairTabButton(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val c = rageColors
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .background(if (selected) c.surface else androidx.compose.ui.graphics.Color.Transparent)
            .clickable(onClick = onClick)
            .padding(vertical = 10.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = if (selected) c.accent else c.fgSecondary,
            modifier = Modifier.size(16.dp),
        )
        Text(
            text = label,
            style = RageType.button,
            color = if (selected) c.fgEmphasis else c.fgSecondary,
        )
    }
}

@Composable
private fun PairingBridgeCard(
    target: PendingKey,
    verifiedByQr: Boolean,
    readableCount: Int,
    syncing: Boolean,
    syncDone: Int,
    syncTotal: Int,
    onPairAndSync: () -> Unit,
    onBlock: () -> Unit,
    onReset: () -> Unit,
) {
    val c = rageColors
    val targetLabel = target.deviceLabel.ifBlank { target.displayName }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(c.surface, RoundedCornerShape(12.dp))
            .border(1.dp, if (verifiedByQr) c.success else c.border, RoundedCornerShape(12.dp))
            .padding(16.dp)
            .testTag("pair-bridge-card"),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Visual bridge: [This phone] ── 4F9A · 8C12 ── [Device]
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.weight(1f)) {
                Icon(
                    imageVector = Icons.Outlined.Smartphone,
                    contentDescription = null,
                    tint = c.success,
                    modifier = Modifier.size(26.dp),
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.pair_this_phone),
                    style = RageType.caption,
                    color = c.fgSecondary,
                    maxLines = 1,
                )
            }

            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.weight(1.4f)) {
                Text(
                    text = target.shortSas,
                    style = RageType.mono.copy(fontSize = 16.sp, fontWeight = FontWeight.SemiBold),
                    color = c.fgEmphasis,
                    modifier = Modifier.testTag("pair-bridge-sas"),
                )
                Spacer(modifier = Modifier.height(4.dp))
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(1.dp)
                        .background(if (verifiedByQr) c.success else c.border),
                )
            }

            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.weight(1f)) {
                Icon(
                    imageVector = Icons.Outlined.Computer,
                    contentDescription = null,
                    tint = c.accent,
                    modifier = Modifier.size(26.dp),
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = targetLabel,
                    style = RageType.caption,
                    color = c.fgEmphasis,
                    maxLines = 1,
                )
            }
        }

        Text(
            text = if (verifiedByQr) {
                stringResource(R.string.pair_qr_verified_count, readableCount)
            } else {
                stringResource(R.string.pair_manual_sas_hint, readableCount)
            },
            style = RageType.caption,
            color = if (verifiedByQr) c.success else c.fgSecondary,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(),
        )

        if (syncing) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (syncTotal > 0) {
                    LinearProgressIndicator(
                        progress = { (syncDone.toFloat() / syncTotal.toFloat()).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth(),
                        color = c.accent,
                        trackColor = c.surfaceSunken,
                    )
                    Text(
                        text = stringResource(R.string.pair_syncing_progress, syncDone, syncTotal),
                        style = RageType.caption,
                        color = c.fgSecondary,
                    )
                } else {
                    LinearProgressIndicator(
                        modifier = Modifier.fillMaxWidth(),
                        color = c.accent,
                        trackColor = c.surfaceSunken,
                    )
                }
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            RageButton(
                label = stringResource(R.string.pair_and_sync),
                icon = Icons.Outlined.Sync,
                enabled = !syncing,
                onClick = onPairAndSync,
                modifier = Modifier.weight(1.4f).testTag("pair-sync-btn"),
                fullWidth = true,
            )
            RageButton(
                label = stringResource(R.string.pair_block),
                icon = Icons.Outlined.Block,
                variant = ButtonVariant.Secondary,
                enabled = !syncing,
                onClick = onBlock,
                modifier = Modifier.weight(1f).testTag("pair-block-btn"),
                fullWidth = true,
            )
        }

        if (!syncing) {
            TextButton(
                onClick = onReset,
                modifier = Modifier.align(Alignment.CenterHorizontally),
            ) {
                Text(text = stringResource(R.string.pair_scan_another), color = c.fgSecondary)
            }
        }
    }
}
