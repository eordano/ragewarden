package ragewarden.ragedroid.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.HelpOutline
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ragewarden.ragedroid.R
import ragewarden.ragedroid.data.BitwardenVaultRepository
import ragewarden.ragedroid.data.BitwardenVaultRepository.PendingKey
import ragewarden.ragedroid.data.VaultBridge
import ragewarden.ragedroid.ui.components.AppBar
import ragewarden.ragedroid.ui.components.AuditDetailsSheet
import ragewarden.ragedroid.ui.components.BackButton
import ragewarden.ragedroid.ui.components.ButtonVariant
import ragewarden.ragedroid.ui.components.RageButton
import ragewarden.ragedroid.ui.theme.RageType
import ragewarden.ragedroid.ui.theme.rageColors
import ragewarden.ragedroid.ui.uiString

/**
 * Keys added to the account that this phone does not encrypt to yet. Each is
 * approved here (trusted on this phone only) or rejected ("Not mine"), which
 * revokes it for the whole account.
 */
@Composable
fun KeyApprovalScreen(
    onBack: () -> Unit,
    onToast: (String) -> Unit = {},
    onPairQr: (() -> Unit)? = null,
    repo: BitwardenVaultRepository? = VaultBridge.repository(),
    initial: List<PendingKey>? = null,
) {
    val c = rageColors
    val scope = rememberCoroutineScope()
    var pending by remember { mutableStateOf(initial) }
    var tick by remember { mutableStateOf(0) }
    var working by remember { mutableStateOf(false) }
    var rejecting by remember { mutableStateOf<PendingKey?>(null) }
    var inspecting by remember { mutableStateOf<PendingKey?>(null) }

    LaunchedEffect(repo, tick) {
        if (initial == null || tick > 0) {
            pending = withContext(Dispatchers.IO) { repo?.pendingKeys().orEmpty() }
        }
    }

    Column(modifier = Modifier.fillMaxSize().background(c.background)) {
        AppBar(
            title = stringResource(R.string.pending_keys_title),
            leading = { BackButton(onBack) },
            trailing = {
                if (onPairQr != null) {
                    IconButton(onClick = onPairQr) {
                        Icon(
                            imageVector = Icons.Outlined.QrCodeScanner,
                            contentDescription = stringResource(R.string.pair_device_title),
                            tint = c.fgPrimary,
                        )
                    }
                }
            },
        )
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = stringResource(R.string.pending_keys_intro),
                style = RageType.body.copy(fontSize = 14.sp, lineHeight = 20.sp),
                color = c.fgPrimary,
            )
            if (onPairQr != null) {
                RageButton(
                    label = stringResource(R.string.pair_scan_qr),
                    icon = Icons.Outlined.QrCodeScanner,
                    variant = ButtonVariant.Secondary,
                    fullWidth = true,
                    onClick = onPairQr,
                )
            }
            val list = pending
            if (list != null && list.isEmpty()) {
                Text(
                    text = stringResource(R.string.no_pending_keys),
                    style = RageType.body,
                    color = c.success,
                    modifier = Modifier.testTag("no-pending-keys"),
                )
            }
            list.orEmpty().forEach { key ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(c.surfaceSunken, RoundedCornerShape(8.dp))
                        .border(1.dp, c.border, RoundedCornerShape(8.dp))
                        .padding(12.dp)
                        .testTag("pending-key-${key.id}"),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = listOf(key.displayName, key.deviceLabel).filter { it.isNotBlank() }.joinToString(" · "),
                            style = RageType.rowTitle,
                            color = c.fgEmphasis,
                            modifier = Modifier.weight(1f),
                        )
                        IconButton(onClick = { inspecting = key }) {
                            Icon(
                                imageVector = Icons.Outlined.HelpOutline,
                                contentDescription = stringResource(R.string.audit_details_cd),
                                tint = c.fgSecondary,
                            )
                        }
                    }
                    Text(
                        text = "${key.shortSas} · ${key.shortFingerprint}",
                        style = RageType.mono.copy(fontSize = 12.sp),
                        color = c.fgSecondary,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        RageButton(
                            label = stringResource(R.string.approve_label),
                            onClick = {
                                val r = repo ?: return@RageButton
                                scope.launch {
                                    withContext(Dispatchers.IO) { r.approveKey(key) }
                                    onToast(uiString(R.string.key_approved))
                                    tick++
                                }
                            },
                            enabled = !working,
                            modifier = Modifier.weight(1f).testTag("approve-${key.id}"),
                        )
                        RageButton(
                            label = stringResource(R.string.not_mine_label),
                            onClick = { rejecting = key },
                            variant = ButtonVariant.Secondary,
                            enabled = !working,
                            modifier = Modifier.weight(1f).testTag("reject-${key.id}"),
                        )
                    }
                }
            }
        }
    }

    rejecting?.let { key ->
        AlertDialog(
            onDismissRequest = { rejecting = null },
            title = { Text(stringResource(R.string.not_mine_label)) },
            text = { Text(stringResource(R.string.key_will_be_revoked, key.displayName)) },
            confirmButton = {
                TextButton(onClick = {
                    rejecting = null
                    val r = repo ?: return@TextButton
                    working = true
                    scope.launch {
                        r.rejectKey(key)
                            .onSuccess { onToast(uiString(R.string.key_rejected)) }
                            .onFailure { e -> onToast(e.message ?: e.toString()) }
                        working = false
                        tick++
                    }
                }, modifier = Modifier.testTag("confirm-reject")) { Text(stringResource(R.string.not_mine_label)) }
            },
            dismissButton = { TextButton(onClick = { rejecting = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    inspecting?.let { key ->
        AuditDetailsSheet(
            open = true,
            onDismiss = { inspecting = null },
            rows = listOf(
                uiString(R.string.audit_device) to key.deviceLabel.ifBlank { key.displayName },
                uiString(R.string.audit_algorithm) to key.kind,
                uiString(R.string.audit_sas) to key.shortSas,
                uiString(R.string.audit_fingerprint) to key.fingerprint,
                uiString(R.string.audit_entry_id) to key.id,
            ),
        )
    }
}
