package com.vphoneos.tlsinspector.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.json.JSONObject

@Composable
fun VerdictBadge(
    verdict: String,
    modifier: Modifier = Modifier
) {
    val norm = verdict.trim().uppercase()
    val isDark = isSystemInDarkTheme()
    val (bg, fg, border) = when {
        norm.contains("PASS") || norm.contains("OK") || norm.contains("VERIFIED") ||
            norm.contains("RUNNING") || norm.contains("SUCCESS") || norm.contains("TERSEDIA") ->
            Triple(
                Color(0xFF16A34A).copy(alpha = if (isDark) 0.22f else 0.14f),
                if (isDark) Color(0xFF4ADE80) else Color(0xFF15803D),
                Color(0xFF16A34A).copy(alpha = 0.45f)
            )
        norm.contains("WARN") || norm.contains("PARTIAL") || norm.contains("STOPPED") ||
            norm.contains("ELEVATED") || norm.contains("PENDING") ->
            Triple(
                Color(0xFFD97706).copy(alpha = if (isDark) 0.22f else 0.14f),
                if (isDark) Color(0xFFFBBF24) else Color(0xFFB45309),
                Color(0xFFD97706).copy(alpha = 0.45f)
            )
        norm.contains("FAIL") || norm.contains("ERROR") || norm.contains("DENIED") ||
            norm.contains("BLOCKED") || norm.contains("DITOLAK") ->
            Triple(
                Color(0xFFDC2626).copy(alpha = if (isDark) 0.22f else 0.14f),
                if (isDark) Color(0xFFF87171) else Color(0xFFB91C1C),
                Color(0xFFDC2626).copy(alpha = 0.45f)
            )
        else ->
            Triple(
                Color(0xFF0284C7).copy(alpha = if (isDark) 0.22f else 0.12f),
                if (isDark) Color(0xFF38BDF8) else Color(0xFF0369A1),
                Color(0xFF0284C7).copy(alpha = 0.40f)
            )
    }

    Surface(
        shape = RoundedCornerShape(50),
        color = bg,
        border = BorderStroke(1.dp, border),
        modifier = modifier
    ) {
        Text(
            text = verdict.trim(),
            color = fg,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
        )
    }
}

@Composable
fun StatusCard(
    title: String,
    value: String,
    verdictBadge: String? = null
) {
    val clipboard = LocalClipboardManager.current
    Card(
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f)),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f)
                )
                if (!verdictBadge.isNullOrBlank()) {
                    VerdictBadge(verdict = verdictBadge)
                }
                IconButton(
                    onClick = { clipboard.setText(AnnotatedString("$title\n$value")) },
                    modifier = Modifier.size(24.dp)
                ) {
                    Icon(
                        Icons.Default.ContentCopy,
                        contentDescription = "Salin",
                        modifier = Modifier.size(14.dp),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            SelectionContainer {
                Text(
                    text = value,
                    style = MaterialTheme.typography.bodyMedium,
                    maxLines = 12,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
fun MetricCard(
    title: String,
    value: String,
    modifier: Modifier = Modifier,
    badge: String? = null
) {
    Card(
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f)),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.45f)),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = title.uppercase(),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                if (!badge.isNullOrBlank()) {
                    VerdictBadge(verdict = badge)
                }
            }
            SelectionContainer {
                Text(
                    text = value,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
fun ExpandableCheckCard(check: JSONObject) {
    var expanded by remember { mutableStateOf(false) }
    val checkName = check.optString("check_name", "").takeIf { it.isNotBlank() && it != "null" } ?: "Pemeriksaan"
    val status = check.optString("status", "").takeIf { it.isNotBlank() && it != "null" } ?: "UNKNOWN"
    val summary = check.optString("summary", "").takeIf { it.isNotBlank() && it != "null" } ?: "—"
    val checkId = check.optString("check_id", "").takeIf { it.isNotBlank() && it != "null" } ?: "—"
    val confidence = check.optString("confidence", "").takeIf { it.isNotBlank() && it != "null" } ?: "—"
    val errorDetails = if (check.isNull("error_details")) null else check.optString("error_details", "").takeIf { it.isNotBlank() && it != "null" }
    val chevronRotation by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        label = "checkCardChevron"
    )

    Card(
        onClick = { expanded = !expanded },
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f)),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = checkName,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f)
                )
                VerdictBadge(verdict = status)
                Icon(
                    imageVector = Icons.Default.KeyboardArrowDown,
                    contentDescription = if (expanded) "Tutup detail" else "Buka detail",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier
                        .size(20.dp)
                        .rotate(chevronRotation)
                )
            }
            SelectionContainer {
                Text(
                    text = summary,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            AnimatedVisibility(
                visible = expanded,
                enter = expandVertically() + fadeIn(),
                exit = shrinkVertically() + fadeOut()
            ) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 4.dp)
                ) {
                    val detailText = buildString {
                        append("ID: $checkId | Keyakinan: $confidence")
                        if (errorDetails != null) {
                            append("\nDetail Error: $errorDetails")
                        }
                        append("\nBukti: ${check.optJSONObject("evidence")?.toString(2) ?: "{}"}")
                    }
                    SelectionContainer {
                        Text(
                            text = detailText,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }
            }
        }
    }
}
