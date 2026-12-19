package com.vphoneos.tlsinspector.ui

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.os.Build
import android.util.LruCache
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.material3.TabRowDefaults.SecondaryIndicator
import androidx.compose.material3.TabRowDefaults.tabIndicatorOffset
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class InstalledAppEntry(
    val label: String,
    val packageName: String,
    val isSystem: Boolean
)

private object AppIconCache {
    private val cache = LruCache<String, ImageBitmap>(180)
    fun get(pkg: String): ImageBitmap? = cache.get(pkg)
    fun put(pkg: String, bmp: ImageBitmap) {
        cache.put(pkg, bmp)
    }
}

/**
 * Memuat seluruh aplikasi terpasang (User & System, termasuk package tanpa launcher activity
 * atau yang sedang disabled/hidden), melakukan deduplikasi packageName, dan mengurutkan alfabetis.
 */
fun loadInstalledApps(context: Context): List<InstalledAppEntry> {
    val pm = context.packageManager
    val flags = PackageManager.GET_META_DATA or
        PackageManager.MATCH_DISABLED_COMPONENTS or
        PackageManager.MATCH_UNINSTALLED_PACKAGES

    val appMap = LinkedHashMap<String, ApplicationInfo>()

    val appsList = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledApplications(flags)
        }
    }.getOrElse {
        runCatching {
            @Suppress("DEPRECATION")
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
        }.getOrDefault(emptyList())
    }
    for (app in appsList) {
        appMap.putIfAbsent(app.packageName, app)
    }

    val pkgList = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(flags)
        }
    }.getOrDefault(emptyList())
    for (pkg in pkgList) {
        val ai = pkg.applicationInfo ?: continue
        appMap.putIfAbsent(pkg.packageName, ai)
    }

    return appMap.values
        .map { ai ->
            val rawLabel = runCatching { pm.getApplicationLabel(ai).toString() }
                .getOrNull()
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?: ai.packageName
            val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            InstalledAppEntry(
                label = rawLabel,
                packageName = ai.packageName,
                isSystem = isSystem
            )
        }
        .distinctBy { it.packageName }
        .sortedWith(compareBy<InstalledAppEntry> { it.isSystem }.thenBy { it.label.lowercase() })
}

/**
 * Memfilter daftar aplikasi berdasarkan tab aktif (Pengguna vs Sistem) dan query nama/package.
 */
fun filterInstalledApps(
    apps: List<InstalledAppEntry>,
    showSystem: Boolean,
    query: String
): List<InstalledAppEntry> {
    val q = query.trim()
    return apps.filter { app ->
        app.isSystem == showSystem &&
            (q.isEmpty() ||
                app.label.contains(q, ignoreCase = true) ||
                app.packageName.contains(q, ignoreCase = true))
    }
}

/**
 * Memuat ikon aplikasi via PackageManager dan mengonversinya menjadi ImageBitmap 96x96.
 * Mengembalikan null jika package tidak memiliki ikon standar (akan memakai fallback ikon default).
 */
fun loadAppIconBitmap(context: Context, packageName: String): ImageBitmap? {
    AppIconCache.get(packageName)?.let { return it }
    return runCatching {
        val pm = context.packageManager
        val drawable: Drawable = runCatching { pm.getApplicationIcon(packageName) }
            .getOrElse {
                val ai = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getApplicationInfo(packageName, 0)
                }
                ai.loadIcon(pm)
            }

        val sizePx = 96
        val bitmap = if (drawable is BitmapDrawable && drawable.bitmap != null) {
            Bitmap.createScaledBitmap(drawable.bitmap, sizePx, sizePx, true)
        } else {
            val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            drawable.setBounds(0, 0, canvas.width, canvas.height)
            drawable.draw(canvas)
            bmp
        }
        val imageBmp = bitmap.asImageBitmap()
        AppIconCache.put(packageName, imageBmp)
        imageBmp
    }.getOrNull()
}

private val PickerBg = Color(0xFF1A1D21)
private val PickerSurface = Color(0xFF232830)
private val PickerCyan = Color(0xFF38BDF8)
private val PickerTextPrimary = Color(0xFFF1F5F9)
private val PickerTextSecondary = Color(0xFF94A3B8)
private val PickerSelectedBg = Color(0xFF2B3A4A)
private val PickerDivider = Color(0xFF2E3540)

@Composable
fun AppPickerDialog(
    selectedPackage: String,
    onSelectPackage: (String) -> Unit,
    onReset: () -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    var selectedTabIndex by remember { mutableIntStateOf(0) } // 0 = Pengguna, 1 = Sistem
    var query by remember { mutableStateOf("") }

    val appsState by produceState<List<InstalledAppEntry>?>(initialValue = null, key1 = context) {
        value = withContext(Dispatchers.IO) { loadInstalledApps(context) }
    }

    val allApps = appsState
    val userCount = remember(allApps) { allApps?.count { !it.isSystem } ?: 0 }
    val systemCount = remember(allApps) { allApps?.count { it.isSystem } ?: 0 }
    val filteredApps = remember(allApps, selectedTabIndex, query) {
        if (allApps == null) emptyList()
        else filterInstalledApps(allApps, showSystem = selectedTabIndex == 1, query = query)
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            shape = RoundedCornerShape(18.dp),
            color = PickerBg,
            contentColor = PickerTextPrimary,
            border = BorderStroke(1.dp, PickerDivider),
            modifier = Modifier
                .fillMaxWidth(0.94f)
                .heightIn(max = 620.dp)
        ) {
            GlobalSelectableContainer {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                // Judul Dialog
                Text(
                    text = "Pilih Aplikasi Target",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = PickerTextPrimary
                )

                // Tab Bar: Pengguna | Sistem
                TabRow(
                    selectedTabIndex = selectedTabIndex,
                    containerColor = PickerSurface,
                    contentColor = PickerCyan,
                    indicator = { tabPositions ->
                        SecondaryIndicator(
                            modifier = Modifier.tabIndicatorOffset(tabPositions[selectedTabIndex]),
                            color = PickerCyan
                        )
                    },
                    modifier = Modifier.clip(RoundedCornerShape(10.dp))
                ) {
                    Tab(
                        selected = selectedTabIndex == 0,
                        onClick = { selectedTabIndex = 0 },
                        text = {
                            Text(
                                "Pengguna ($userCount)",
                                color = if (selectedTabIndex == 0) PickerCyan else PickerTextSecondary,
                                fontWeight = if (selectedTabIndex == 0) FontWeight.Bold else FontWeight.Normal,
                                maxLines = 1
                            )
                        }
                    )
                    Tab(
                        selected = selectedTabIndex == 1,
                        onClick = { selectedTabIndex = 1 },
                        text = {
                            Text(
                                "Sistem ($systemCount)",
                                color = if (selectedTabIndex == 1) PickerCyan else PickerTextSecondary,
                                fontWeight = if (selectedTabIndex == 1) FontWeight.Bold else FontWeight.Normal,
                                maxLines = 1
                            )
                        }
                    )
                }

                // Search Bar
                SelectableInputScope {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        placeholder = { Text("Cari nama / package", color = PickerTextSecondary) },
                        leadingIcon = {
                            Icon(Icons.Default.Search, contentDescription = null, tint = PickerCyan)
                        },
                        trailingIcon = {
                            if (query.isNotEmpty()) {
                                IconButton(onClick = { query = "" }) {
                                    Icon(Icons.Default.Close, contentDescription = "Bersihkan", tint = PickerTextSecondary)
                                }
                            }
                        },
                        singleLine = true,
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedTextColor = PickerTextPrimary,
                            unfocusedTextColor = PickerTextPrimary,
                            focusedBorderColor = PickerCyan,
                            unfocusedBorderColor = PickerDivider,
                            cursorColor = PickerCyan
                        ),
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                // Area Daftar Aplikasi (Scrollable, tombol bawah tetap terlihat)
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false)
                        .heightIn(min = 180.dp, max = 360.dp)
                ) {
                    when {
                        allApps == null -> {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(vertical = 32.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                CircularProgressIndicator(color = PickerCyan)
                                Text("Memuat daftar aplikasi...", color = PickerTextSecondary, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                        filteredApps.isEmpty() -> {
                            Text(
                                text = "Tidak ada aplikasi yang cocok.",
                                color = PickerTextSecondary,
                                style = MaterialTheme.typography.bodyMedium,
                                modifier = Modifier.align(Alignment.Center).padding(24.dp)
                            )
                        }
                        else -> {
                            LazyColumn(modifier = Modifier.fillMaxWidth()) {
                                items(filteredApps, key = { it.packageName }) { app ->
                                    val isSelected = selectedPackage.trim() == app.packageName
                                    AppPickerRow(
                                        app = app,
                                        selected = isSelected,
                                        onClick = { onSelectPackage(app.packageName) }
                                    )
                                    HorizontalDivider(color = PickerDivider.copy(alpha = 0.7f))
                                }
                            }
                        }
                    }
                }

                // Tombol Aksi Bawah (Tetap terlihat, tidak ikut ter-scroll)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = onReset) {
                        Text("Reset", color = PickerCyan)
                    }
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = onDismiss,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = PickerCyan,
                            contentColor = Color(0xFF0A1929)
                        )
                    ) {
                        Text("Tutup", fontWeight = FontWeight.SemiBold)
                    }
                }
            }
            }
        }
    }
}

@Composable
private fun AppPickerRow(
    app: InstalledAppEntry,
    selected: Boolean,
    onClick: () -> Unit
) {
    val context = LocalContext.current
    val iconBitmap by produceState<ImageBitmap?>(
        initialValue = AppIconCache.get(app.packageName),
        key1 = app.packageName
    ) {
        if (value == null) {
            value = withContext(Dispatchers.IO) {
                loadAppIconBitmap(context, app.packageName)
            }
        }
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(if (selected) PickerSelectedBg else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Box(
            modifier = Modifier
                .size(38.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(PickerSurface),
            contentAlignment = Alignment.Center
        ) {
            val bmp = iconBitmap
            if (bmp != null) {
                Image(
                    bitmap = bmp,
                    contentDescription = app.label,
                    contentScale = ContentScale.Crop,
                    modifier = Modifier.fillMaxSize()
                )
            } else {
                Icon(
                    imageVector = Icons.Default.Android,
                    contentDescription = null,
                    tint = PickerCyan,
                    modifier = Modifier.size(22.dp)
                )
            }
        }

        SelectionContainer(modifier = Modifier.weight(1f)) {
            Column {
                Text(
                    text = app.label,
                    color = PickerTextPrimary,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = app.packageName,
                    color = PickerTextSecondary,
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }

        if (selected) {
            Icon(
                imageVector = Icons.Default.Check,
                contentDescription = "Terpilih",
                tint = PickerCyan,
                modifier = Modifier.size(20.dp)
            )
        }
    }
}
