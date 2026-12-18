package com.vphoneos.tlsinspector.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.vphoneos.tlsinspector.ScreenTab

data class DrawerMenuItem(
    val tab: ScreenTab,
    val label: String,
    val icon: ImageVector
)

data class DrawerMenuGroup(
    val key: String,
    val title: String,
    val items: List<DrawerMenuItem>
)

val AppDrawerGroups: List<DrawerMenuGroup> = listOf(
    DrawerMenuGroup(
        key = "ringkasan",
        title = "Ringkasan",
        items = listOf(
            DrawerMenuItem(ScreenTab.Dashboard, "Dashboard", Icons.Default.Dashboard)
        )
    ),
    DrawerMenuGroup(
        key = "diagnostik",
        title = "Diagnostik (Phase 1-2)",
        items = listOf(
            DrawerMenuItem(ScreenTab.Environment, "Lingkungan", Icons.Default.Memory),
            DrawerMenuItem(ScreenTab.Scan, "Pemindaian", Icons.Default.Search),
            DrawerMenuItem(ScreenTab.Processes, "Proses", Icons.Default.ListAlt),
            DrawerMenuItem(ScreenTab.NetProcesses, "Proses IP/Port", Icons.Default.Router),
            DrawerMenuItem(ScreenTab.TargetStatus, "Cek APK Running", Icons.Default.AppSettingsAlt),
            DrawerMenuItem(ScreenTab.Libraries, "Library", Icons.Default.Extension),
            DrawerMenuItem(ScreenTab.TlsStack, "Cronet/SSL", Icons.Default.Security),
            DrawerMenuItem(ScreenTab.Reports, "Laporan", Icons.Default.Description)
        )
    ),
    DrawerMenuGroup(
        key = "frida_patch",
        title = "Frida & Patch (Phase 3)",
        items = listOf(
            DrawerMenuItem(ScreenTab.OperationMode, "Mode", Icons.Default.Tune),
            DrawerMenuItem(ScreenTab.PatchAuth, "Otorisasi", Icons.Default.VerifiedUser),
            DrawerMenuItem(ScreenTab.PatchPlan, "Patch Plan", Icons.Default.Assignment),
            DrawerMenuItem(ScreenTab.BackupMgr, "Backup", Icons.Default.Backup),
            DrawerMenuItem(ScreenTab.PatchExec, "Eksekusi", Icons.Default.Build),
            DrawerMenuItem(ScreenTab.RollbackHist, "Rollback", Icons.Default.Restore),
            DrawerMenuItem(ScreenTab.RuntimeObs, "Runtime TLS", Icons.Default.Visibility),
            DrawerMenuItem(ScreenTab.FridaMgr, "Frida", Icons.Default.Terminal),
            DrawerMenuItem(ScreenTab.FridaRuntime, "Frida Runtime", Icons.Default.PlayCircle),
            DrawerMenuItem(ScreenTab.AuditLog, "Audit Log", Icons.Default.History)
        )
    ),
    DrawerMenuGroup(
        key = "diagnostik_lanjutan",
        title = "Diagnostik Lanjutan (Phase 5-9)",
        items = listOf(
            DrawerMenuItem(ScreenTab.TlsDeep, "TLS Deep Analysis", Icons.Default.Analytics),
            DrawerMenuItem(ScreenTab.EvidenceExp, "Evidence Explorer", Icons.Default.Hub),
            DrawerMenuItem(ScreenTab.RootCause, "Root Cause", Icons.Default.BugReport),
            DrawerMenuItem(ScreenTab.Remediation, "Remediation Center", Icons.Default.AutoFixHigh),
            DrawerMenuItem(ScreenTab.BeforeAfter, "Before / After", Icons.Default.Compare)
        )
    ),
    DrawerMenuGroup(
        key = "sistem",
        title = "Sistem",
        items = listOf(
            DrawerMenuItem(ScreenTab.Settings, "Pengaturan", Icons.Default.Settings),
            DrawerMenuItem(ScreenTab.Changelog, "Changelog Update", Icons.Default.NewReleases),
            DrawerMenuItem(ScreenTab.About, "Tentang", Icons.Default.Info)
        )
    )
)

private val DrawerBg = Color(0xFF1A1D21)
private val DrawerGroupCyan = Color(0xFF38BDF8)
private val DrawerTextPrimary = Color(0xFFF1F5F9)
private val DrawerTextSecondary = Color(0xFFCBD5E1)
private val DrawerActivePill = Color(0xFF2B3A4A)
private val DrawerActiveBorder = Color(0xFF3B526B)
private val DrawerDivider = Color(0xFF2A3038)

@Composable
fun VtiNavigationDrawerContent(
    currentTab: ScreenTab,
    expandedGroups: Map<String, Boolean>,
    appVersionName: String,
    onToggleGroup: (String) -> Unit,
    onSelectTab: (ScreenTab) -> Unit
) {
    ModalDrawerSheet(
        drawerContainerColor = DrawerBg,
        drawerContentColor = DrawerTextPrimary,
        modifier = Modifier.widthIn(min = 270.dp, max = 310.dp)
    ) {
        // Header Sidebar
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .statusBarsPadding()
                .padding(horizontal = 18.dp, vertical = 16.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Icon(
                    Icons.Default.Shield,
                    contentDescription = null,
                    tint = DrawerGroupCyan,
                    modifier = Modifier.size(26.dp)
                )
                Column {
                    Text(
                        "VPhoneOS TLS Inspector",
                        color = DrawerTextPrimary,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        "v$appVersionName • Security Console",
                        color = DrawerTextSecondary.copy(alpha = 0.75f),
                        style = MaterialTheme.typography.labelSmall
                    )
                }
            }
        }
        HorizontalDivider(color = DrawerDivider)

        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .navigationBarsPadding(),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            AppDrawerGroups.forEach { group ->
                val isExpanded = expandedGroups[group.key] ?: true
                item(key = "group_${group.key}") {
                    DrawerGroupHeader(
                        title = group.title,
                        isExpanded = isExpanded,
                        onClick = { onToggleGroup(group.key) }
                    )
                    AnimatedVisibility(
                        visible = isExpanded,
                        enter = expandVertically() + fadeIn(),
                        exit = shrinkVertically() + fadeOut()
                    ) {
                        Column(
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                            modifier = Modifier.padding(bottom = 6.dp)
                        ) {
                            group.items.forEach { item ->
                                DrawerMenuItemRow(
                                    item = item,
                                    selected = currentTab == item.tab,
                                    onClick = { onSelectTab(item.tab) }
                                )
                            }
                        }
                    }
                }
            }
            item(key = "bottom_spacer") {
                Spacer(Modifier.height(24.dp))
            }
        }
    }
}

@Composable
private fun DrawerGroupHeader(
    title: String,
    isExpanded: Boolean,
    onClick: () -> Unit
) {
    val chevronRotation by animateFloatAsState(
        targetValue = if (isExpanded) 0f else -90f,
        label = "drawerChevronRotation"
    )
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = title,
            color = DrawerGroupCyan,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        Icon(
            imageVector = Icons.Default.KeyboardArrowDown,
            contentDescription = if (isExpanded) "Tutup $title" else "Buka $title",
            tint = DrawerGroupCyan,
            modifier = Modifier
                .size(20.dp)
                .rotate(chevronRotation)
        )
    }
}

@Composable
private fun DrawerMenuItemRow(
    item: DrawerMenuItem,
    selected: Boolean,
    onClick: () -> Unit
) {
    val shape = RoundedCornerShape(50)
    Surface(
        onClick = onClick,
        shape = shape,
        color = if (selected) DrawerActivePill else Color.Transparent,
        border = if (selected) BorderStroke(1.dp, DrawerActiveBorder) else null,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                imageVector = item.icon,
                contentDescription = null,
                tint = if (selected) DrawerGroupCyan else DrawerTextSecondary,
                modifier = Modifier.size(20.dp)
            )
            Text(
                text = item.label,
                color = if (selected) DrawerTextPrimary else DrawerTextSecondary,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}
