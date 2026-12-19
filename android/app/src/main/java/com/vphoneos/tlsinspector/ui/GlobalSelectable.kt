package com.vphoneos.tlsinspector.ui

import androidx.compose.foundation.text.selection.DisableSelection
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier

/**
 * Pembungkus global agar seluruh teks di dalam subtree (judul, isi kartu, tombol,
 * chip, tab, label, maupun dialog) dapat diseleksi dengan long-press dan disalin.
 *
 * Isolasi per subtree (layar aktif, drawer, top bar, dialog) mencegah crash
 * `IllegalArgumentException: layouts are not part of the same hierarchy` pada Compose.
 */
@Composable
fun GlobalSelectableContainer(
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit
) {
    SelectionContainer(modifier = modifier) {
        content()
    }
}

/**
 * Memutus sementara SelectionRegistrar luar pada komponen input teks
 * (`OutlinedTextField` / `BasicTextField`) agar mekanisme seleksi bawaan field
 * tidak berbenturan dengan `SelectionContainer` parent, sementara input tetap
 * bisa diketik dan diseleksi secara normal.
 */
@Composable
fun SelectableInputScope(
    content: @Composable () -> Unit
) {
    DisableSelection {
        content()
    }
}
