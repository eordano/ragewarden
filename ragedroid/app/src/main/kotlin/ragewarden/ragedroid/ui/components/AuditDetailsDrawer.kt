package ragewarden.ragedroid.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import ragewarden.ragedroid.R
import ragewarden.ragedroid.ui.theme.RageType
import ragewarden.ragedroid.ui.theme.rageColors

/**
 * Compact power-user `?` audit sheet showing cryptographic details (full
 * fingerprint, algorithm `mlkem1024x25519-sha512`, KDF) without cluttering the
 * primary surface.
 */
@Composable
fun AuditDetailsSheet(
    open: Boolean,
    onDismiss: () -> Unit,
    title: String = stringResource(R.string.audit_details_title),
    rows: List<Pair<String, String>>,
) {
    val c = rageColors
    Sheet(open = open, onDismiss = onDismiss, title = title) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(c.surface, RoundedCornerShape(10.dp))
                .border(1.dp, c.border, RoundedCornerShape(10.dp)),
        ) {
            rows.forEachIndexed { idx, (label, value) ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(3.dp),
                ) {
                    Text(
                        text = label,
                        style = RageType.caption.copy(fontSize = 11.5.sp),
                        color = c.fgSecondary,
                    )
                    Mono(
                        text = value,
                        size = 12,
                        color = c.fgEmphasis,
                    )
                }
                if (idx < rows.lastIndex) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(1.dp)
                            .background(c.divider),
                    )
                }
            }
        }
    }
}
