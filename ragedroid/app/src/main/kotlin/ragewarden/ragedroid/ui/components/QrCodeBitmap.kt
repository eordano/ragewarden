package ragewarden.ragedroid.ui.components

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Pause
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import kotlinx.coroutines.delay
import ragewarden.ragedroid.R
import ragewarden.ragedroid.ui.theme.RageType
import ragewarden.ragedroid.ui.theme.rageColors

/**
 * Pure QR encoder wrapping the already-bundled `zxing-android-embedded`
 * (`QRCodeWriter`, ECC-L, 2-module quiet zone) rendered into crisp theme colors.
 */
object QrCodeBitmap {
    fun encode(
        content: String,
        fgArgb: Int,
        bgArgb: Int,
        minSizePx: Int = 512,
    ): ImageBitmap? {
        if (content.isBlank()) return null
        return runCatching {
            val hints = mapOf(
                EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L,
                EncodeHintType.MARGIN to 2,
                EncodeHintType.CHARACTER_SET to "UTF-8",
            )
            val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 0, 0, hints)
            val mw = matrix.width
            val mh = matrix.height
            val scale = (minSizePx / maxOf(mw, mh)).coerceAtLeast(1)
            val w = mw * scale
            val h = mh * scale
            val pixels = IntArray(w * h)
            for (y in 0 until mh) {
                for (x in 0 until mw) {
                    val color = if (matrix.get(x, y)) fgArgb else bgArgb
                    val baseY = y * scale
                    val baseX = x * scale
                    for (dy in 0 until scale) {
                        val row = (baseY + dy) * w + baseX
                        for (dx in 0 until scale) {
                            pixels[row + dx] = color
                        }
                    }
                }
            }
            Bitmap.createBitmap(pixels, w, h, Bitmap.Config.ARGB_8888).asImageBitmap()
        }.getOrNull()
    }
}

@Composable
fun QrCodeView(
    content: String,
    modifier: Modifier = Modifier,
    size: Dp = 224.dp,
    contentDescriptionText: String = stringResource(R.string.qr_code_cd),
    fgColor: Color = rageColors.fgEmphasis,
    bgColor: Color = rageColors.surfaceElevated,
) {
    val c = rageColors
    val fgArgb = fgColor.toArgb()
    val bgArgb = bgColor.toArgb()
    val bitmap = remember(content, fgArgb, bgArgb) {
        QrCodeBitmap.encode(content, fgArgb, bgArgb)
    }

    Box(
        modifier = modifier
            .size(size)
            .clip(RoundedCornerShape(12.dp))
            .background(bgColor)
            .border(1.dp, c.border, RoundedCornerShape(12.dp))
            .padding(10.dp),
        contentAlignment = Alignment.Center,
    ) {
        if (bitmap != null) {
            Image(
                bitmap = bitmap,
                contentDescription = contentDescriptionText,
                filterQuality = FilterQuality.None,
                modifier = Modifier.size(size - 20.dp),
            )
        }
    }
}

/**
 * Animated multi-frame QR display for large post-quantum public keys
 * (`rw-pub:1/3:...`, `rw-pub:2/3:...`, `rw-pub:3/3:...`).
 * Cycles frames every 900 ms with clickable frame pills and Pause/Resume.
 */
@Composable
fun AnimatedPubkeyQr(
    frames: List<String>,
    modifier: Modifier = Modifier,
    size: Dp = 240.dp,
) {
    val c = rageColors
    if (frames.isEmpty()) return

    var index by remember(frames) { mutableIntStateOf(0) }
    var paused by remember(frames) { mutableStateOf(false) }

    LaunchedEffect(frames, paused) {
        if (frames.size <= 1 || paused) return@LaunchedEffect
        while (true) {
            delay(900L)
            index = (index + 1) % frames.size
        }
    }

    val safeIndex = index.coerceIn(0, frames.lastIndex)
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        QrCodeView(
            content = frames[safeIndex],
            size = size,
            contentDescriptionText = stringResource(R.string.qr_frame_cd, safeIndex + 1, frames.size),
        )
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            frames.indices.forEach { i ->
                val active = i == safeIndex
                val label = "${i + 1}/${frames.size}"
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .background(if (active) c.accent else c.surface)
                        .border(1.dp, if (active) c.accent else c.border, RoundedCornerShape(6.dp))
                        .clickable {
                            index = i
                            paused = true
                        }
                        .padding(horizontal = 10.dp, vertical = 5.dp)
                        .semantics { contentDescription = label },
                ) {
                    Text(
                        text = label,
                        style = RageType.mono.copy(fontSize = 11.5.sp),
                        color = if (active) c.background else c.fgSecondary,
                    )
                }
            }
            if (frames.size > 1) {
                IconButton(
                    onClick = { paused = !paused },
                    modifier = Modifier.size(32.dp),
                ) {
                    Icon(
                        imageVector = if (paused) Icons.Outlined.PlayArrow else Icons.Outlined.Pause,
                        contentDescription = stringResource(if (paused) R.string.qr_resume else R.string.qr_pause),
                        tint = c.fgPrimary,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
        }
    }
}
