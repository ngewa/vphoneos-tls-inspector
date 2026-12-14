package com.vphoneos.tlsinspector.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val BluePrimaryLight = Color(0xFF1565C0)
private val BlueSecondaryLight = Color(0xFF0288D1)
private val BlueTertiaryLight = Color(0xFF00838F)

private val BluePrimaryDark = Color(0xFF90CAF9)
private val BlueSecondaryDark = Color(0xFF81D4FA)
private val BlueTertiaryDark = Color(0xFF80DEEA)

private val LightColors = lightColorScheme(
    primary = BluePrimaryLight,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD6E4FF),
    onPrimaryContainer = Color(0xFF001B3E),
    secondary = BlueSecondaryLight,
    tertiary = BlueTertiaryLight,
    background = Color(0xFFF6F9FC),
    surface = Color.White,
    surfaceVariant = Color(0xFFE9EFF6)
)

private val DarkColors = darkColorScheme(
    primary = BluePrimaryDark,
    onPrimary = Color(0xFF003258),
    primaryContainer = Color(0xFF00497D),
    onPrimaryContainer = Color(0xFFD1E4FF),
    secondary = BlueSecondaryDark,
    tertiary = BlueTertiaryDark,
    background = Color(0xFF0D141D),
    surface = Color(0xFF131C27),
    surfaceVariant = Color(0xFF1E2938)
)

@Composable
fun VtiTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content
    )
}
