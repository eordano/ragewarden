package ragewarden.ragedroid.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.os.Bundle
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.print.PageRange
import android.print.PrintAttributes
import android.print.PrintDocumentAdapter
import android.print.PrintDocumentInfo
import android.print.PrintManager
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.ArrowForward
import androidx.compose.material.icons.outlined.AccountTree
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import java.security.SecureRandom
import org.json.JSONArray
import org.json.JSONObject
import ragewarden.ragedroid.R
import ragewarden.ragedroid.data.VaultBridge
import ragewarden.ragedroid.data.audit.AuditAction
import ragewarden.ragedroid.di.appEntryPoint
import ragewarden.ragedroid.jni.RageNative
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import kotlinx.collections.immutable.ImmutableList
import kotlinx.collections.immutable.persistentListOf
import kotlinx.collections.immutable.toImmutableList
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ragewarden.ragedroid.data.GeneratedRecovery
import ragewarden.ragedroid.data.RecipientStore
import ragewarden.ragedroid.data.Recovery
import ragewarden.ragedroid.identities.enrollRecovery
import ragewarden.ragedroid.ui.components.AnimatedPubkeyQr
import ragewarden.ragedroid.ui.components.AppBar
import ragewarden.ragedroid.ui.components.BackButton
import ragewarden.ragedroid.ui.components.Field
import ragewarden.ragedroid.ui.components.IconBtn
import ragewarden.ragedroid.ui.components.Mono
import ragewarden.ragedroid.ui.components.RageButton
import ragewarden.ragedroid.ui.components.ButtonVariant
import ragewarden.ragedroid.ui.components.Sheet
import ragewarden.ragedroid.ui.components.TextInput
import ragewarden.ragedroid.ui.theme.RageType
import ragewarden.ragedroid.ui.theme.rageColors
import java.io.FileOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import ragewarden.ragedroid.ui.uiString

private enum class PaperRecoveryStep { Generate, Verify, Done }
private enum class PaperBackupTab { Words, PublicKey }

private data class DerivedChildPublicKey(
    val armoredPubkey: String,
    val purpose: String,
    val index: Int,
    val label: String,
    val fingerprint: String,
    val shortSas: String,
)

class PaperRecoveryViewModel : ViewModel() {
    var generated by mutableStateOf<GeneratedRecovery?>(null)
        private set
    val answers = mutableStateOf(emptyMap<Int, String>())
    private var challengeFor: Int = -1
    private var challengeIdx: List<Int> = emptyList()

    init {
        viewModelScope.launch { generated = withContext(Dispatchers.IO) { Recovery.generate() } }
    }

    fun challenge(size: Int): List<Int> {
        if (size != challengeFor) {
            val rng = SecureRandom()
            val set = mutableSetOf<Int>()
            while (set.size < minOf(3, size)) set.add(rng.nextInt(size))
            challengeIdx = set.sorted()
            challengeFor = size
        }
        return challengeIdx
    }
}

private val LOADING_PHRASE: ImmutableList<String> = persistentListOf(
    "...", "...", "...", "...", "...", "...",
    "...", "...", "...", "...", "...", "...",
    "...", "...", "...", "...", "...", "...",
    "...", "...", "...", "...", "...", "...",
)

@Composable
fun PaperRecoveryWizardScreen(
    onBack: () -> Unit,
    onComplete: () -> Unit,
    onToast: (String) -> Unit = {},
    onTestNow: (() -> Unit)? = null,
    recipientStore: RecipientStore? = null,
    accountId: String? = null,
) {
    val c = rageColors
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val model: PaperRecoveryViewModel = viewModel()
    var step by rememberSaveable { mutableStateOf(PaperRecoveryStep.Generate) }
    val generated = model.generated
    var saving by remember { mutableStateOf(false) }
    var saveError by remember { mutableStateOf<String?>(null) }

    val attemptPersist: () -> Unit = persist@{
        if (saving) return@persist
        val ready = generated
        if (ready == null) {
            saveError = uiString(R.string.recovery_phrase_is_still_being_generated)
            return@persist
        }
        if (recipientStore == null || accountId.isNullOrBlank()) {
            saveError = uiString(R.string.configuration_error_no_active_account_sign)
            return@persist
        }
        saving = true
        scope.launch {
            val result = runCatching { recipientStore.add(accountId, enrollRecovery(ready)) }
            saving = false
            result.onSuccess {
                saveError = null
                step = PaperRecoveryStep.Done
                runCatching {
                    context.appEntryPoint().auditFeed().record(
                        action = AuditAction.EnrollIdentity,
                        item = uiString(R.string.paper_recovery),
                        reason = uiString(R.string.recovery_recipient_added),
                    )
                }
                runCatching { VaultBridge.repository()?.pushRecipientRegistry() }
            }.onFailure { e ->
                saveError = if (e is ragewarden.ragedroid.data.StoreUnreadableException) {
                    context.getString(R.string.key_list_unreadable_enrol)
                } else {
                    uiString(R.string.we_couldn_t_save_your_recovery)
                }
                onToast(uiString(R.string.save_failed, e.message ?: e::class.simpleName.orEmpty()))
            }
        }
    }
    val mnemonic = generated?.mnemonic
    val phrase: ImmutableList<String> = remember(mnemonic) {
        mnemonic?.split(' ', '\t', '\n')
            ?.filter { it.isNotBlank() }
            ?.toImmutableList()
            ?: LOADING_PHRASE
    }
    val challenge = model.challenge(phrase.size)
    val answers = model.answers

    val allCorrect = challenge.all { i ->
        (answers.value[i] ?: "").trim().lowercase() == phrase[i]
    }

    Column(modifier = Modifier.fillMaxSize().background(c.background)) {
        when (step) {
            PaperRecoveryStep.Generate -> {
                var activeTab by rememberSaveable { mutableStateOf(PaperBackupTab.Words) }
                var deriveSheetOpen by remember { mutableStateOf(false) }

                AppBar(
                    title = stringResource(R.string.paper_recovery),
                    subtitle = stringResource(R.string.step_1_of_2),
                    leading = { BackButton(onBack) },
                )

                // Words / Public key tabs
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 18.dp, vertical = 6.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(c.surfaceSunken)
                        .border(1.dp, c.border, RoundedCornerShape(10.dp))
                        .padding(3.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    listOf(
                        Triple(PaperBackupTab.Words, R.string.paper_tab_words, Icons.Outlined.Description),
                        Triple(PaperBackupTab.PublicKey, R.string.paper_tab_pubkey, Icons.Outlined.QrCode2),
                    ).forEach { (t, labelRes, icon) ->
                        val selected = activeTab == t
                        Row(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (selected) c.surface else androidx.compose.ui.graphics.Color.Transparent)
                                .clickable { activeTab = t }
                                .padding(vertical = 8.dp)
                                .testTag("paper-tab-${t.name}"),
                            horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                imageVector = icon,
                                contentDescription = null,
                                tint = if (selected) c.accent else c.fgSecondary,
                                modifier = Modifier.size(15.dp),
                            )
                            Text(
                                text = stringResource(labelRes),
                                style = RageType.button,
                                color = if (selected) c.fgEmphasis else c.fgSecondary,
                            )
                        }
                    }
                }

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(start = 18.dp, end = 18.dp, top = 8.dp, bottom = 18.dp),
                ) {
                    if (activeTab == PaperBackupTab.Words) {
                        Text(
                            text = stringResource(R.string.write_these_24_words_down),
                            style = RageType.h1.copy(
                                fontSize = 22.sp,
                                lineHeight = 26.sp,
                                letterSpacing = (-0.015).em,
                            ),
                            color = c.fgEmphasis,
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        Text(
                            text = stringResource(R.string.this_phrase_is_your_last_resort),
                            style = RageType.body.copy(
                                fontSize = 14.5.sp,
                                lineHeight = 22.sp,
                            ),
                            color = c.fgPrimary,
                        )
                        Spacer(modifier = Modifier.height(16.dp))
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(c.surfaceElevated, RoundedCornerShape(12.dp))
                                .border(1.dp, c.border, RoundedCornerShape(12.dp))
                                .padding(horizontal = 14.dp, vertical = 16.dp),
                        ) {
                            val rows = phrase.size / 2
                            for (rowIndex in 0 until rows) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(14.dp),
                                ) {
                                    PhraseWord(
                                        index = rowIndex,
                                        word = phrase[rowIndex],
                                        modifier = Modifier.weight(1f),
                                    )
                                    PhraseWord(
                                        index = rowIndex + rows,
                                        word = phrase[rowIndex + rows],
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                                if (rowIndex < rows - 1) {
                                    Spacer(modifier = Modifier.height(8.dp))
                                }
                            }
                        }
                        Spacer(modifier = Modifier.height(14.dp))
                        WarningCalloutPaper(
                            text = stringResource(R.string.don_t_screenshot_don_t_type),
                        )
                        Spacer(modifier = Modifier.height(14.dp))
                        RageButton(
                            label = stringResource(R.string.print_recovery_sheet),
                            onClick = {
                                val ready = generated
                                if (ready == null) {
                                    onToast(uiString(R.string.recovery_phrase_is_still_being_generated))
                                } else {
                                    printRecoverySheet(context, ready)
                                }
                            },
                            icon = Icons.Outlined.Description,
                            variant = ButtonVariant.Secondary,
                            fullWidth = true,
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        RageButton(
                            label = stringResource(R.string.i_ve_written_them_down),
                            onClick = { step = PaperRecoveryStep.Verify },
                            icon = Icons.AutoMirrored.Outlined.ArrowForward,
                            fullWidth = true,
                        )
                    } else {
                        // Public key export tab: animated 3-frame QR + Copy + Share .pub + Derive child key
                        val ready = generated
                        if (ready == null) {
                            Text(
                                text = stringResource(R.string.recovery_phrase_is_still_being_generated),
                                style = RageType.body,
                                color = c.fgSecondary,
                            )
                        } else {
                            PublicKeyExportSection(
                                armoredPubkey = ready.armoredPubkey,
                                label = uiString(R.string.paper_recovery),
                                onCopy = { pub ->
                                    copyPublicKey(context, pub)
                                    onToast(uiString(R.string.pubkey_copied))
                                },
                                onShare = { pub, filename ->
                                    sharePublicKey(context, pub, filename)
                                },
                                onDeriveChild = { deriveSheetOpen = true },
                            )
                        }
                    }
                }

                if (deriveSheetOpen && generated != null) {
                    DeriveChildKeySheet(
                        phrase = generated.mnemonic,
                        onDismiss = { deriveSheetOpen = false },
                        onCopy = { pub ->
                            copyPublicKey(context, pub)
                            onToast(uiString(R.string.pubkey_copied))
                        },
                        onShare = { pub, filename ->
                            sharePublicKey(context, pub, filename)
                        },
                    )
                }
            }
            PaperRecoveryStep.Verify -> {
                AppBar(
                    title = stringResource(R.string.confirm),
                    subtitle = stringResource(R.string.step_2_of_2),
                    leading = {
                        IconBtn(
                            icon = Icons.AutoMirrored.Outlined.ArrowBack,
                            contentDescription = stringResource(R.string.back),
                            onClick = { step = PaperRecoveryStep.Generate },
                        )
                    },
                )
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(start = 18.dp, end = 18.dp, bottom = 18.dp),
                ) {
                    Text(
                        text = stringResource(R.string.type_3_words_to_confirm),
                        style = RageType.h1.copy(
                            fontSize = 22.sp,
                            lineHeight = 26.sp,
                            letterSpacing = (-0.015).em,
                        ),
                        color = c.fgEmphasis,
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = stringResource(R.string.we_ll_only_verify_these_three),
                        style = RageType.body.copy(fontSize = 14.5.sp, lineHeight = 22.sp),
                        color = c.fgSecondary,
                    )
                    Spacer(modifier = Modifier.height(16.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        challenge.forEach { i ->
                            val ans = answers.value[i] ?: ""
                            val correct = ans.isNotEmpty() && ans.trim().lowercase() == phrase[i]
                            val wrong = ans.isNotEmpty() && !correct
                            Field(label = stringResource(R.string.word, i + 1)) {
                                Box {
                                    Box(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .border(
                                                1.dp,
                                                when {
                                                    correct -> c.success
                                                    wrong -> c.danger
                                                    else -> c.border
                                                },
                                                RoundedCornerShape(8.dp),
                                            ),
                                    ) {
                                        TextInput(
                                            value = ans,
                                            onValueChange = { v ->
                                                answers.value = answers.value + (i to v)
                                            },
                                            placeholder = stringResource(R.string.word_2, i + 1),
                                            mono = true,
                                        )
                                    }
                                    if (correct) {
                                        Icon(
                                            imageVector = Icons.Outlined.Check,
                                            contentDescription = null,
                                            tint = c.success,
                                            modifier = Modifier
                                                .align(Alignment.CenterEnd)
                                                .padding(end = 12.dp)
                                                .size(16.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    RageButton(
                        label = when {
                            saving -> stringResource(R.string.saving)
                            allCorrect -> stringResource(R.string.confirm_recipient)
                            else -> stringResource(R.string.all_three_must_match)
                        },
                        onClick = attemptPersist,
                        icon = Icons.Outlined.Check,
                        fullWidth = true,
                        enabled = allCorrect && !saving,
                    )
                }
            }
            PaperRecoveryStep.Done -> {
                AppBar(title = stringResource(R.string.recipient_enrolled))
                PaperRecoveryDone(onTestNow = onTestNow, onComplete = onComplete)
            }
        }
    }

    val errorMessage = saveError
    if (errorMessage != null) {
        val isMisconfig = recipientStore == null || accountId.isNullOrBlank()
        AlertDialog(
            onDismissRequest = {},
            title = { Text(stringResource(R.string.save_failed_2)) },
            text = {
                Column {
                    Text(
                        text = errorMessage,
                        style = RageType.body.copy(fontSize = 14.sp, lineHeight = 20.sp),
                        color = c.fgPrimary,
                    )
                    if (!isMisconfig) {
                        Spacer(modifier = Modifier.height(12.dp))
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(c.surfaceSunken, RoundedCornerShape(8.dp))
                                .border(1.dp, c.border, RoundedCornerShape(8.dp))
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                        ) {
                            Text(
                                text = phrase.joinToString(" "),
                                style = RageType.mono.copy(
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 13.sp,
                                    lineHeight = 19.sp,
                                ),
                                color = c.fgEmphasis,
                            )
                        }
                    }
                }
            },
            confirmButton = {
                if (isMisconfig) {
                    TextButton(onClick = {
                        saveError = null
                        onBack()
                    }) { Text(stringResource(R.string.back)) }
                } else {
                    TextButton(
                        enabled = !saving,
                        onClick = {
                            saveError = null
                            attemptPersist()
                        },
                    ) { Text(stringResource(R.string.retry)) }
                }
            },
            dismissButton = {
                if (!isMisconfig) {
                    TextButton(onClick = {
                        saveError = null
                        onBack()
                    }) { Text(stringResource(R.string.cancel)) }
                }
            },
        )
    }
}

@Composable
private fun PhraseWord(
    index: Int,
    word: String,
    modifier: Modifier = Modifier,
) {
    val c = rageColors
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.Bottom,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            text = (index + 1).toString().padStart(2, '0'),
            style = RageType.mono.copy(fontSize = 11.sp),
            color = c.fgSecondary,
            modifier = Modifier.widthIn(min = 22.dp),
            textAlign = TextAlign.End,
        )
        Text(
            text = word,
            style = RageType.mono.copy(
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
            ),
            color = c.fgEmphasis,
        )
    }
}

private fun printRecoverySheet(context: Context, recovery: GeneratedRecovery) {
    val printManager = context.getSystemService(Context.PRINT_SERVICE) as? PrintManager ?: return
    val jobName = context.getString(R.string.ragedroid_paper_recovery_sheet)
    val adapter = RecoverySheetPrintAdapter(jobName, recovery)
    printManager.print(jobName, adapter, PrintAttributes.Builder().build())
}

private fun fingerprintFor(armoredPubkey: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(armoredPubkey.toByteArray(Charsets.UTF_8))
    return digest.take(8).joinToString(":") { "%02x".format(it) }
}

private class RecoverySheetPrintAdapter(
    private val jobName: String,
    private val recovery: GeneratedRecovery,
) : PrintDocumentAdapter() {

    private var pageWidth: Int = 0
    private var pageHeight: Int = 0

    override fun onLayout(
        oldAttributes: PrintAttributes?,
        newAttributes: PrintAttributes,
        cancellationSignal: CancellationSignal?,
        callback: LayoutResultCallback,
        extras: Bundle?,
    ) {
        if (cancellationSignal?.isCanceled == true) {
            callback.onLayoutCancelled()
            return
        }
        val mediaSize = newAttributes.mediaSize ?: PrintAttributes.MediaSize.ISO_A4
        val resolution = newAttributes.resolution ?: PrintAttributes.Resolution("default", "default", 72, 72)
        pageWidth = (mediaSize.widthMils / 1000.0 * resolution.horizontalDpi).toInt()
        pageHeight = (mediaSize.heightMils / 1000.0 * resolution.verticalDpi).toInt()

        val info = PrintDocumentInfo.Builder(jobName)
            .setContentType(PrintDocumentInfo.CONTENT_TYPE_DOCUMENT)
            .setPageCount(1)
            .build()
        callback.onLayoutFinished(info, true)
    }

    override fun onWrite(
        pages: Array<out PageRange>?,
        destination: ParcelFileDescriptor,
        cancellationSignal: CancellationSignal?,
        callback: WriteResultCallback,
    ) {
        if (cancellationSignal?.isCanceled == true) {
            callback.onWriteCancelled()
            return
        }
        val document = PdfDocument()
        try {
            val pageInfo = PdfDocument.PageInfo.Builder(pageWidth, pageHeight, 0).create()
            val page = document.startPage(pageInfo)
            drawSheet(page.canvas, pageWidth, pageHeight)
            document.finishPage(page)
            FileOutputStream(destination.fileDescriptor).use { out ->
                document.writeTo(out)
            }
            callback.onWriteFinished(arrayOf(PageRange.ALL_PAGES))
        } catch (e: IOException) {
            callback.onWriteFailed(e.localizedMessage)
        } finally {
            document.close()
        }
    }

    private fun drawSheet(canvas: android.graphics.Canvas, w: Int, h: Int) {
        val dpi = 72f
        val margin = dpi * 0.75f
        val contentLeft = margin
        val contentRight = w - margin
        var y = margin + dpi * 0.4f

        val titlePaint = Paint().apply {
            isAntiAlias = true
            color = 0xFF111111.toInt()
            textSize = 22f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        val subtitlePaint = Paint().apply {
            isAntiAlias = true
            color = 0xFF444444.toInt()
            textSize = 11f
            typeface = Typeface.SANS_SERIF
        }
        val bodyPaint = Paint().apply {
            isAntiAlias = true
            color = 0xFF222222.toInt()
            textSize = 10f
            typeface = Typeface.SANS_SERIF
        }
        val monoPaint = Paint().apply {
            isAntiAlias = true
            color = 0xFF000000.toInt()
            textSize = 13f
            typeface = Typeface.MONOSPACE
        }
        val labelPaint = Paint().apply {
            isAntiAlias = true
            color = 0xFF777777.toInt()
            textSize = 8f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        val rulePaint = Paint().apply {
            color = 0xFF888888.toInt()
            strokeWidth = 0.6f
        }

        canvas.drawText(uiString(R.string.ragedroid_paper_recovery_sheet), contentLeft, y, titlePaint)
        y += 18f
        val date = SimpleDateFormat("yyyy-MM-dd HH:mm z", Locale.US).format(Date())
        val fp = fingerprintFor(recovery.armoredPubkey)
        canvas.drawText(uiString(R.string.generated_fingerprint, date, fp), contentLeft, y, subtitlePaint)
        y += 18f
        canvas.drawLine(contentLeft, y, contentRight, y, rulePaint)
        y += 22f

        val warning = uiString(R.string.anyone_with_all_24_words_can)
        y = drawWrapped(canvas, warning, bodyPaint, contentLeft, y, contentRight - contentLeft, 13f)
        y += 14f

        canvas.drawText(uiString(R.string.recovery_words), contentLeft, y, labelPaint)
        y += 14f

        val words = recovery.mnemonic.split(' ', '\t', '\n').filter { it.isNotBlank() }
        val cols = 4
        val rows = (words.size + cols - 1) / cols
        val colWidth = (contentRight - contentLeft) / cols
        val rowHeight = 22f
        for (r in 0 until rows) {
            for (col in 0 until cols) {
                val idx = r * cols + col
                if (idx >= words.size) continue
                val x = contentLeft + col * colWidth
                val numLabel = (idx + 1).toString().padStart(2, '0') + "."
                canvas.drawText(numLabel, x, y + r * rowHeight, labelPaint)
                canvas.drawText(words[idx], x + 22f, y + r * rowHeight, monoPaint)
            }
        }
        y += rows * rowHeight + 14f

        canvas.drawLine(contentLeft, y, contentRight, y, rulePaint)
        y += 18f
        canvas.drawText(uiString(R.string.public_key_armored), contentLeft, y, labelPaint)
        y += 12f
        val pubMono = Paint(monoPaint).apply { textSize = 8.5f }
        for (line in recovery.armoredPubkey.split('\n')) {
            if (y > h - margin) break
            canvas.drawText(line, contentLeft, y, pubMono)
            y += 11f
        }
    }

    private fun drawWrapped(
        canvas: android.graphics.Canvas,
        text: String,
        paint: Paint,
        x: Float,
        startY: Float,
        maxWidth: Float,
        lineHeight: Float,
    ): Float {
        var y = startY
        val words = text.split(' ')
        val line = StringBuilder()
        for (word in words) {
            val candidate = if (line.isEmpty()) word else "$line $word"
            if (paint.measureText(candidate) <= maxWidth) {
                line.clear()
                line.append(candidate)
            } else {
                canvas.drawText(line.toString(), x, y, paint)
                y += lineHeight
                line.clear()
                line.append(word)
            }
        }
        if (line.isNotEmpty()) {
            canvas.drawText(line.toString(), x, y, paint)
            y += lineHeight
        }
        return y
    }
}

@Composable
private fun WarningCalloutPaper(text: String) {
    val c = rageColors
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(c.surfaceSunken, RoundedCornerShape(8.dp))
            .border(1.dp, c.warning.copy(alpha = 0.6f), RoundedCornerShape(8.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Icon(
            imageVector = Icons.Outlined.WarningAmber,
            contentDescription = null,
            tint = c.warning,
            modifier = Modifier.padding(top = 2.dp).size(16.dp),
        )
        Text(
            text = text,
            style = RageType.body.copy(
                fontSize = 13.sp,
                lineHeight = 19.sp,
                fontStyle = FontStyle.Italic,
            ),
            color = c.fgSecondary,
        )
    }
}

private fun encodeFramesSafe(armoredPubkey: String, count: Int = 3): List<String> = runCatching {
    val bytes = RageNative.encodePubkeyFrames(armoredPubkey, count)
    val arr = JSONArray(String(bytes, Charsets.UTF_8))
    (0 until arr.length()).map(arr::getString)
}.getOrDefault(emptyList())

private fun copyPublicKey(context: Context, armoredPubkey: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    cm.setPrimaryClip(ClipData.newPlainText(context.getString(R.string.paper_clip_label), armoredPubkey))
}

private fun sharePublicKey(context: Context, armoredPubkey: String, filename: String) {
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, "$filename.pub")
        putExtra(Intent.EXTRA_TEXT, armoredPubkey)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    runCatching { context.startActivity(Intent.createChooser(intent, "$filename.pub")) }
}

@Composable
private fun PublicKeyExportSection(
    armoredPubkey: String,
    label: String,
    onCopy: (String) -> Unit,
    onShare: (String, String) -> Unit,
    onDeriveChild: (() -> Unit)? = null,
) {
    val c = rageColors
    val frames = remember(armoredPubkey) { encodeFramesSafe(armoredPubkey, 3) }
    val fp = remember(armoredPubkey) { fingerprintFor(armoredPubkey) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(c.surface, RoundedCornerShape(12.dp))
            .border(1.dp, c.border, RoundedCornerShape(12.dp))
            .padding(16.dp)
            .testTag("paper-pubkey-export"),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = stringResource(R.string.paper_pubkey_desc),
            style = RageType.caption,
            color = c.fgSecondary,
            textAlign = TextAlign.Center,
        )
        if (frames.isNotEmpty()) {
            AnimatedPubkeyQr(frames = frames, size = 236.dp)
        }
        Mono(
            text = fp,
            size = 12,
            color = c.fgSecondary,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            RageButton(
                label = stringResource(R.string.copy_public_key),
                icon = Icons.Outlined.ContentCopy,
                variant = ButtonVariant.Secondary,
                onClick = { onCopy(armoredPubkey) },
                modifier = Modifier.weight(1f).testTag("paper-copy-pub"),
                fullWidth = true,
            )
            RageButton(
                label = stringResource(R.string.share_pub),
                icon = Icons.Outlined.Share,
                variant = ButtonVariant.Secondary,
                onClick = { onShare(armoredPubkey, label.lowercase().replace(' ', '-')) },
                modifier = Modifier.weight(1f).testTag("paper-share-pub"),
                fullWidth = true,
            )
        }
        if (onDeriveChild != null) {
            RageButton(
                label = stringResource(R.string.derive_child_key),
                icon = Icons.Outlined.AccountTree,
                variant = ButtonVariant.Secondary,
                fullWidth = true,
                onClick = onDeriveChild,
                modifier = Modifier.testTag("paper-derive-child"),
            )
        }
    }
}

@Composable
private fun DeriveChildKeySheet(
    phrase: String,
    onDismiss: () -> Unit,
    onCopy: (String) -> Unit,
    onShare: (String, String) -> Unit,
) {
    val c = rageColors
    val scope = rememberCoroutineScope()
    var purpose by remember { mutableStateOf("workstation") }
    var indexText by remember { mutableStateOf("0") }
    var label by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var derived by remember { mutableStateOf<DerivedChildPublicKey?>(null) }

    Sheet(open = true, onDismiss = onDismiss, title = stringResource(R.string.derive_child_key)) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            OutlinedTextField(
                value = purpose,
                onValueChange = { purpose = it.lowercase(); error = null },
                label = { Text(stringResource(R.string.child_purpose_label)) },
                placeholder = { Text(stringResource(R.string.child_purpose_placeholder)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = indexText,
                onValueChange = { indexText = it.filter(Char::isDigit); error = null },
                label = { Text(stringResource(R.string.child_index_label)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = label,
                onValueChange = { label = it },
                label = { Text(stringResource(R.string.child_label_optional)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            error?.let { Text(text = it, style = RageType.caption, color = c.danger) }
            RageButton(
                label = stringResource(R.string.derive_export_pubkey),
                fullWidth = true,
                onClick = {
                    val idx = indexText.toIntOrNull()
                    if (idx == null || idx < 0) {
                        error = uiString(R.string.child_index_invalid)
                        return@RageButton
                    }
                    val p = purpose.trim()
                    val lbl = label.trim().ifEmpty { "$p-$idx" }
                    scope.launch {
                        runCatching {
                            withContext(Dispatchers.IO) {
                                val bytes = RageNative.exportRecoveryPublicKey(phrase, p, idx, lbl)
                                val o = JSONObject(String(bytes, Charsets.UTF_8))
                                DerivedChildPublicKey(
                                    armoredPubkey = o.getString("armored_pubkey"),
                                    purpose = o.getString("purpose"),
                                    index = o.getInt("index"),
                                    label = o.getString("label"),
                                    fingerprint = o.getString("fingerprint"),
                                    shortSas = o.getString("short_sas"),
                                )
                            }
                        }.onSuccess {
                            derived = it
                            error = null
                        }.onFailure { e ->
                            error = e.message ?: e.toString()
                        }
                    }
                },
            )
            derived?.let { child ->
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "${child.purpose}:${child.index} · ${child.shortSas}",
                    style = RageType.mono.copy(fontSize = 12.sp),
                    color = c.fgEmphasis,
                )
                PublicKeyExportSection(
                    armoredPubkey = child.armoredPubkey,
                    label = child.label,
                    onCopy = onCopy,
                    onShare = onShare,
                )
            }
        }
    }
}

@Composable
internal fun PaperRecoveryDone(onTestNow: (() -> Unit)?, onComplete: () -> Unit) {
    val c = rageColors
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(start = 24.dp, end = 24.dp, top = 24.dp, bottom = 18.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Box(
                modifier = Modifier
                    .size(64.dp)
                    .background(c.success, RoundedCornerShape(32.dp)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Outlined.Check,
                    contentDescription = null,
                    tint = c.background,
                    modifier = Modifier.size(32.dp),
                )
            }
            Spacer(modifier = Modifier.height(18.dp))
            Text(
                text = stringResource(R.string.recovery_identity_ready),
                style = RageType.h1.copy(
                    fontSize = 26.sp,
                    lineHeight = 30.sp,
                    letterSpacing = (-0.015).em,
                ),
                color = c.fgEmphasis,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = stringResource(R.string.saved_as_a_recipient_on_this),
                style = RageType.body.copy(fontSize = 15.sp, lineHeight = 22.sp),
                color = c.fgSecondary,
                textAlign = TextAlign.Center,
                modifier = Modifier.widthIn(max = 320.dp),
            )
        }
        if (onTestNow != null) {
            RageButton(
                label = stringResource(R.string.test_it_now),
                onClick = onTestNow,
                variant = ButtonVariant.Secondary,
                fullWidth = true,
            )
            Spacer(modifier = Modifier.height(8.dp))
        }
        RageButton(
            label = stringResource(R.string.done),
            onClick = onComplete,
            icon = Icons.AutoMirrored.Outlined.ArrowForward,
            fullWidth = true,
        )
    }
}
