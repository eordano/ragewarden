package ragewarden.ragedroid.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import ragewarden.ragedroid.R
import ragewarden.ragedroid.data.BitwardenVaultRepository
import ragewarden.ragedroid.data.VaultBridge
import ragewarden.ragedroid.ui.components.AppBar
import ragewarden.ragedroid.ui.components.BackButton
import ragewarden.ragedroid.ui.components.ButtonVariant
import ragewarden.ragedroid.ui.components.RageButton
import ragewarden.ragedroid.ui.theme.RageType
import ragewarden.ragedroid.ui.theme.rageColors
import ragewarden.ragedroid.ui.uiString

/**
 * Imports a paper recovery phrase: every item the phrase was a recipient of is
 * re-wrapped to this device's keys, and a phrase missing from the registry is
 * restored to it. A phrase restores access; it is not a way to peek at one
 * item. Nothing of the phrase is kept.
 */
@Composable
fun RecoverFromPhraseScreen(
    onBack: () -> Unit,
    onToast: (String) -> Unit = {},
    onDone: () -> Unit = onBack,
    checkOnly: Boolean = false,
    repo: BitwardenVaultRepository? = VaultBridge.repository(),
) {
    val c = rageColors
    val scope = rememberCoroutineScope()
    var phrase by remember { mutableStateOf("") }
    var working by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf<Pair<Int, Int>?>(null) }
    var result by remember { mutableStateOf<BitwardenVaultRepository.PhraseImport?>(null) }
    var checked by remember { mutableStateOf<String?>(null) }
    var allowDrop by remember { mutableStateOf(false) }
    val notHere = remember(repo) { repo?.itemsNotOpenableHere()?.size ?: 0 }

    val wordCount = remember(phrase) {
        phrase.trim().split(Regex("\\s+")).count { it.isNotBlank() }
    }
    val canImport = wordCount == 24 && !working && repo != null

    Column(modifier = Modifier.fillMaxSize().background(c.background)) {
        AppBar(
            title = stringResource(if (checkOnly) R.string.test_my_paper_backup else R.string.import_recovery_phrase),
            leading = { BackButton(onBack) },
        )
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            val done = result
            if (done != null) {
                Text(
                    text = stringResource(R.string.recovery_phrase_imported),
                    style = RageType.rowTitle,
                    color = c.fgEmphasis,
                )
                Text(
                    text = stringResource(R.string.import_result_summary, done.rewrapped, done.total, done.notOnPhrase),
                    style = RageType.body,
                    color = c.fgPrimary,
                    modifier = Modifier.testTag("import-summary"),
                )
                if (done.restoredToRegistry) {
                    Text(
                        text = stringResource(R.string.import_restored_to_registry),
                        style = RageType.body,
                        color = c.fgSecondary,
                    )
                }
                if (done.revoked) {
                    Text(
                        text = stringResource(R.string.import_phrase_revoked),
                        style = RageType.body,
                        color = c.warning,
                    )
                }
                if (done.keptForOtherKeys.isNotEmpty()) {
                    Text(
                        text = stringResource(R.string.import_kept_for_other_keys, done.keptForOtherKeys.joinToString(", ")),
                        style = RageType.caption,
                        color = c.warning,
                        modifier = Modifier.testTag("import-kept"),
                    )
                }
                if (done.failed.isNotEmpty()) {
                    Text(
                        text = stringResource(R.string.import_failed_items, done.failed.joinToString("\n")),
                        style = RageType.caption,
                        color = c.danger,
                    )
                }
                RageButton(label = stringResource(R.string.done), onClick = onDone, fullWidth = true)
                return@Column
            }

            checked?.let { verdict ->
                Text(
                    text = if (verdict.isEmpty()) {
                        stringResource(R.string.phrase_check_not_this_account)
                    } else {
                        stringResource(R.string.phrase_check_matches, verdict)
                    },
                    style = RageType.body,
                    color = if (verdict.isEmpty()) c.danger else c.success,
                    modifier = Modifier.testTag("check-result"),
                )
            }
            Text(
                text = stringResource(if (checkOnly) R.string.phrase_check_intro else R.string.import_phrase_intro),
                style = RageType.body.copy(fontSize = 14.5.sp, lineHeight = 21.sp),
                color = c.fgPrimary,
            )
            if (notHere > 0 && !checkOnly) {
                Text(
                    text = stringResource(R.string.items_not_openable_here_count, notHere),
                    style = RageType.body,
                    color = c.warning,
                )
            }
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(c.surfaceSunken, RoundedCornerShape(8.dp))
                    .border(1.dp, c.border, RoundedCornerShape(8.dp))
                    .padding(horizontal = 12.dp, vertical = 10.dp),
            ) {
                BasicTextField(
                    value = phrase,
                    onValueChange = { phrase = it },
                    enabled = !working,
                    // No suggestions, autocorrect or learning: a keyboard that
                    // learns words, or syncs them, must never see the phrase.
                    keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
                        autoCorrectEnabled = false,
                        keyboardType = androidx.compose.ui.text.input.KeyboardType.Password,
                        capitalization = androidx.compose.ui.text.input.KeyboardCapitalization.None,
                    ),
                    textStyle = RageType.mono.copy(
                        fontFamily = FontFamily.Monospace,
                        fontSize = 13.5.sp,
                        lineHeight = 20.sp,
                        color = c.fgPrimary,
                    ),
                    cursorBrush = SolidColor(c.accent),
                    modifier = Modifier.fillMaxWidth().height(160.dp).testTag("phrase-input"),
                    decorationBox = { inner ->
                        if (phrase.isEmpty()) {
                            Text(
                                text = stringResource(R.string.abandon_ability_able_about_above),
                                style = RageType.mono.copy(fontFamily = FontFamily.Monospace, fontSize = 13.5.sp, color = c.fgSecondary),
                            )
                        }
                        inner()
                    },
                )
            }
            Text(
                text = stringResource(R.string.of_24_words, wordCount),
                style = RageType.caption.copy(fontSize = 12.sp),
                color = if (wordCount == 24) c.success else c.fgSecondary,
            )
            if (!checkOnly) {
                androidx.compose.foundation.layout.Row(
                    verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    androidx.compose.material3.Checkbox(
                        checked = allowDrop,
                        onCheckedChange = { allowDrop = it },
                        enabled = !working,
                        modifier = Modifier.testTag("import-allow-drop"),
                    )
                    Text(
                        text = stringResource(R.string.import_allow_drop),
                        style = RageType.caption.copy(fontSize = 12.5.sp),
                        color = c.fgSecondary,
                    )
                }
            }
            val p = progress
            RageButton(
                label = when {
                    p != null -> stringResource(R.string.import_progress, p.first, p.second)
                    working -> stringResource(R.string.working)
                    checkOnly -> stringResource(R.string.check_label)
                    else -> stringResource(R.string.import_label)
                },
                onClick = onImport@{
                    val r = repo ?: return@onImport
                    if (!canImport) return@onImport
                    working = true
                    if (checkOnly) {
                        scope.launch {
                            r.checkRecoveryPhrase(phrase)
                                .onSuccess { checked = it.orEmpty() }
                                .onFailure { onToast(uiString(R.string.that_phrase_isn_t_a_valid)) }
                            phrase = ""
                            working = false
                        }
                        return@onImport
                    }
                    scope.launch {
                        val outcome = r.importRecoveryPhrase(phrase, allowDrop) { d, t -> progress = d to t }
                        working = false
                        progress = null
                        phrase = ""
                        outcome.onSuccess {
                            phrase = ""
                            result = it
                        }.onFailure { e ->
                            val msg = e.message.orEmpty()
                            onToast(
                                if (msg.contains("from_phrase") || msg.contains("mnemonic", ignoreCase = true)) {
                                    uiString(R.string.that_phrase_isn_t_a_valid)
                                } else {
                                    msg.ifBlank { uiString(R.string.recover_failed, e.toString()) }
                                },
                            )
                        }
                    }
                },
                icon = Icons.Outlined.Download,
                fullWidth = true,
                enabled = canImport,
            )
            Text(
                text = stringResource(R.string.nothing_is_saved_the_derived_identity),
                style = RageType.caption.copy(fontSize = 12.5.sp, lineHeight = 18.sp),
                color = c.fgSecondary,
            )
            RageButton(
                label = stringResource(R.string.cancel),
                onClick = onBack,
                variant = ButtonVariant.Secondary,
                fullWidth = true,
                enabled = !working,
            )
        }
    }
}
