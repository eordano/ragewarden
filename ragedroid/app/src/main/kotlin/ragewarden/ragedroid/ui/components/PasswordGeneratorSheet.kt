package ragewarden.ragedroid.ui.components

import ragewarden.ragedroid.R
import androidx.compose.ui.res.stringResource
import ragewarden.ragedroid.jni.RageNative
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import ragewarden.ragedroid.ui.theme.RageType
import ragewarden.ragedroid.ui.theme.rageColors

private enum class GenMode { Chars, Words }

private val ResultStyle = RageType.mono.copy(
    fontWeight = FontWeight.Normal,
    fontSize = 16.sp,
    lineHeight = 22.sp,
)

private val ModeTabStyle = RageType.button.copy(fontSize = 12.5.sp, lineHeight = 16.sp)

private val LengthLabelStyle = RageType.sansBody.copy(fontSize = 13.sp, lineHeight = 17.sp)

private val LengthValueStyle = RageType.mono.copy(
    fontWeight = FontWeight.SemiBold,
    fontSize = 13.sp,
    lineHeight = 17.sp,
)

private val WordsHintStyle = RageType.body.copy(
    fontSize = 13.sp,
    lineHeight = 19.5.sp,
    fontStyle = FontStyle.Italic,
)

private val CharsetLabelStyle = TextStyle(
    fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
    fontWeight = FontWeight.Normal,
    fontSize = 14.sp,
    lineHeight = 20.sp,
)

@Composable
fun PasswordGeneratorSheet(
    open: Boolean,
    onClose: () -> Unit,
    onUse: (String) -> Unit,
    onCopy: (String) -> Unit = {},
) {
    val prefs = GeneratorPrefs.of(LocalContext.current)
    var mode by remember { mutableStateOf(prefs.mode) }
    var length by remember { mutableStateOf(prefs.length) }
    var wordCount by remember { mutableStateOf(prefs.words) }
    var upper by remember { mutableStateOf(prefs.upper) }
    var lower by remember { mutableStateOf(prefs.lower) }
    var digits by remember { mutableStateOf(prefs.digits) }
    var symbols by remember { mutableStateOf(prefs.symbols) }
    var separator by remember { mutableStateOf(prefs.separator) }
    var capitalize by remember { mutableStateOf(prefs.capitalize) }
    var withNumber by remember { mutableStateOf(prefs.includeNumber) }
    var pw by remember { mutableStateOf("") }

    val regen: () -> Unit = {
        pw = runCatching {
            if (mode == GenMode.Words) {
                RageNative.generatePassphraseWith(wordCount.coerceIn(3, 24), separator, capitalize, withNumber)
            } else {
                val anyClass = lower || upper || digits || symbols
                RageNative.generatePassword(length.coerceIn(8, 128), lower || !anyClass, upper, digits, symbols)
            }
        }.getOrElse { "" }
    }

    LaunchedEffect(open, mode, length, wordCount, upper, lower, digits, symbols, separator, capitalize, withNumber) {
        if (open) regen()
        prefs.save(mode, length, wordCount, upper, lower, digits, symbols, separator, capitalize, withNumber)
    }

    Sheet(open = open, onDismiss = onClose, title = stringResource(R.string.generate_password)) {
        val c = rageColors
        Column(modifier = Modifier.fillMaxWidth()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = 72.dp)
                    .background(c.tile, RoundedCornerShape(10.dp))
                    .border(1.dp, c.border, RoundedCornerShape(10.dp))
                    .padding(14.dp),
            ) {
                Text(
                    text = pw.ifEmpty { "..." },
                    style = ResultStyle,
                    color = c.fgEmphasis,
                )
            }
            Spacer(modifier = Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RageButton(
                    label = stringResource(R.string.regenerate),
                    onClick = regen,
                    icon = Icons.Outlined.Refresh,
                    variant = ButtonVariant.Secondary,
                )
                RageButton(
                    label = stringResource(R.string.copy),
                    onClick = { onCopy(pw) },
                    icon = Icons.Outlined.ContentCopy,
                    variant = ButtonVariant.Secondary,
                )
                Box(modifier = Modifier.weight(1f)) {
                    RageButton(
                        label = stringResource(R.string.use),
                        onClick = {
                            onUse(pw)
                            onClose()
                        },
                        fullWidth = true,
                    )
                }
            }
            Spacer(modifier = Modifier.height(18.dp))

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(c.tile, RoundedCornerShape(8.dp))
                    .padding(3.dp),
            ) {
                ModeToggle(
                    label = stringResource(R.string.random_characters),
                    active = mode == GenMode.Chars,
                    modifier = Modifier.weight(1f),
                    onClick = { mode = GenMode.Chars },
                )
                ModeToggle(
                    label = stringResource(R.string.memorable_words),
                    active = mode == GenMode.Words,
                    modifier = Modifier.weight(1f),
                    onClick = { mode = GenMode.Words },
                )
            }
            Spacer(modifier = Modifier.height(16.dp))

            if (mode == GenMode.Chars) {
                LengthRow(label = stringResource(R.string.length), value = length)
                Spacer(modifier = Modifier.height(6.dp))
                Slider(
                    value = length.toFloat(),
                    onValueChange = { length = it.toInt() },
                    valueRange = 8f..48f,
                    steps = 39,
                    colors = SliderDefaults.colors(
                        thumbColor = c.accent,
                        activeTrackColor = c.accent,
                        inactiveTrackColor = c.border,
                    ),
                )
                Spacer(modifier = Modifier.height(16.dp))
                CharsetToggle(label = "A-Z", on = upper, onChange = { upper = it }, last = false)
                CharsetToggle(label = "a-z", on = lower, onChange = { lower = it }, last = false)
                CharsetToggle(label = "0-9", on = digits, onChange = { digits = it }, last = false)
                CharsetToggle(label = "!@#%...", on = symbols, onChange = { symbols = it }, last = true)
            } else {
                LengthRow(label = stringResource(R.string.words), value = wordCount)
                Spacer(modifier = Modifier.height(6.dp))
                Slider(
                    value = wordCount.toFloat(),
                    onValueChange = { wordCount = it.toInt() },
                    valueRange = 3f..12f,
                    steps = 8,
                    colors = SliderDefaults.colors(
                        thumbColor = c.accent,
                        activeTrackColor = c.accent,
                        inactiveTrackColor = c.border,
                    ),
                )
                Spacer(modifier = Modifier.height(16.dp))
                CharsetToggle(label = stringResource(R.string.capitalize_words), on = capitalize, onChange = { capitalize = it }, last = false)
                CharsetToggle(label = stringResource(R.string.include_a_number), on = withNumber, onChange = { withNumber = it }, last = false)
                Spacer(modifier = Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(text = stringResource(R.string.separator), style = RageType.body, color = c.fgSecondary)
                    Spacer(modifier = Modifier.weight(1f))
                    for ((value, shown) in SEPARATORS) {
                        val described = stringResource(R.string.separator_named, shown)
                        ModeToggle(
                            label = shown,
                            active = separator == value,
                            modifier = Modifier.semantics { contentDescription = described },
                            onClick = { separator = value },
                        )
                    }
                }
                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    text = stringResource(R.string.hyphenated_words_are_easier_to_dictate),
                    style = WordsHintStyle,
                    color = c.fgSecondary,
                )
            }
        }
    }
}

@Composable
private fun ModeToggle(
    label: String,
    active: Boolean,
    modifier: Modifier,
    onClick: () -> Unit,
) {
    val c = rageColors
    val base = if (active) {
        modifier
            .shadow(elevation = 2.dp, shape = RoundedCornerShape(6.dp))
            .background(c.surface, RoundedCornerShape(6.dp))
    } else {
        modifier.background(Color.Transparent, RoundedCornerShape(6.dp))
    }
    Box(
        modifier = base
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 8.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            style = ModeTabStyle,
            color = if (active) c.fgEmphasis else c.fgSecondary,
        )
    }
}

@Composable
private fun LengthRow(label: String, value: Int) {
    val c = rageColors
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(text = label, style = LengthLabelStyle, color = c.fgPrimary)
        Text(text = value.toString(), style = LengthValueStyle, color = c.fgEmphasis)
    }
}

@Composable
private fun CharsetToggle(
    label: String,
    on: Boolean,
    onChange: (Boolean) -> Unit,
    last: Boolean,
) {
    val c = rageColors
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(text = label, style = CharsetLabelStyle, color = c.fgPrimary)
        Switch(
            checked = on,
            onCheckedChange = onChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = c.background,
                checkedTrackColor = c.accent,
                uncheckedThumbColor = c.surface,
                uncheckedTrackColor = c.border,
                checkedBorderColor = c.accent,
                uncheckedBorderColor = c.border,
            ),
        )
    }
    if (!last) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(1.dp)
                .background(c.divider),
        )
    }
}

private val SEPARATORS = listOf("-" to "-", "." to ".", "_" to "_", " " to "space")

/**
 * The generator's last settings, so a passphrase shape chosen once (word
 * count, capitals, a number, the separator) is what the sheet opens with next
 * time. Not secret: only the shape is kept, never a generated value.
 */
private class GeneratorPrefs private constructor(private val sp: android.content.SharedPreferences) {
    val mode: GenMode get() = runCatching { GenMode.valueOf(sp.getString("mode", null) ?: "") }.getOrDefault(GenMode.Chars)
    val length: Int get() = sp.getInt("length", 20).coerceIn(8, 128)
    val words: Int get() = sp.getInt("words", 4).coerceIn(3, 12)
    val upper: Boolean get() = sp.getBoolean("upper", true)
    val lower: Boolean get() = sp.getBoolean("lower", true)
    val digits: Boolean get() = sp.getBoolean("digits", true)
    val symbols: Boolean get() = sp.getBoolean("symbols", true)
    val separator: String get() = sp.getString("separator", "-")?.takeIf { s -> SEPARATORS.any { it.first == s } } ?: "-"
    val capitalize: Boolean get() = sp.getBoolean("capitalize", false)
    val includeNumber: Boolean get() = sp.getBoolean("includeNumber", false)

    fun save(
        mode: GenMode, length: Int, words: Int, upper: Boolean, lower: Boolean, digits: Boolean,
        symbols: Boolean, separator: String, capitalize: Boolean, includeNumber: Boolean,
    ) {
        sp.edit()
            .putString("mode", mode.name).putInt("length", length).putInt("words", words)
            .putBoolean("upper", upper).putBoolean("lower", lower).putBoolean("digits", digits)
            .putBoolean("symbols", symbols).putString("separator", separator)
            .putBoolean("capitalize", capitalize).putBoolean("includeNumber", includeNumber)
            .apply()
    }

    companion object {
        fun of(context: android.content.Context): GeneratorPrefs =
            GeneratorPrefs(context.getSharedPreferences("ragewarden.generator", android.content.Context.MODE_PRIVATE))
    }
}
