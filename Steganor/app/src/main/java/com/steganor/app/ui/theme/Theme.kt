package com.steganor.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/** Brand colours shared with the launcher icon. */
object Brand {
    val Mint = Color(0xFF7FD9C4)
    val MintDeep = Color(0xFF0F6F63)
    val Violet = Color(0xFFC4B5FF)
    val VioletDeep = Color(0xFF6A57D6)
}

private val DarkColors = darkColorScheme(
    primary = Brand.Mint,
    onPrimary = Color(0xFF06241E),
    primaryContainer = Color(0xFF14463F),
    onPrimaryContainer = Color(0xFFBDF1E5),
    secondary = Brand.Violet,
    onSecondary = Color(0xFF241A5C),
    background = Color(0xFF0E2430),
    onBackground = Color(0xFFE4EEF1),
    surface = Color(0xFF132D3A),
    onSurface = Color(0xFFE4EEF1),
    surfaceVariant = Color(0xFF1B3745),
    onSurfaceVariant = Color(0xFFA2B8C2),
    outline = Color(0xFF4A6878),
    outlineVariant = Color(0xFF2B4958),
    error = Color(0xFFFFA89C),
    onError = Color(0xFF4A0F08),
    errorContainer = Color(0xFF4F1D17),
    onErrorContainer = Color(0xFFFFD9D3),
)

private val LightColors = lightColorScheme(
    primary = Brand.MintDeep,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFCDEFE7),
    onPrimaryContainer = Color(0xFF08342E),
    secondary = Brand.VioletDeep,
    onSecondary = Color.White,
    background = Color(0xFFF2F6F7),
    onBackground = Color(0xFF10262F),
    surface = Color.White,
    onSurface = Color(0xFF10262F),
    surfaceVariant = Color(0xFFE3ECEE),
    onSurfaceVariant = Color(0xFF51676F),
    outline = Color(0xFF8CA2AA),
    outlineVariant = Color(0xFFC9D8DC),
    error = Color(0xFFB3261E),
    onError = Color.White,
    errorContainer = Color(0xFFFCE1DE),
    onErrorContainer = Color(0xFF5C120D),
)

private val Display = FontFamily.Serif
private val Body = FontFamily.SansSerif

private val SteganorTypography = Typography(
    headlineMedium = TextStyle(fontFamily = Display, fontWeight = FontWeight.Medium, fontSize = 30.sp, lineHeight = 36.sp, letterSpacing = (-0.2).sp),
    headlineSmall = TextStyle(fontFamily = Display, fontWeight = FontWeight.Medium, fontSize = 24.sp, lineHeight = 30.sp),
    titleLarge = TextStyle(fontFamily = Display, fontWeight = FontWeight.Medium, fontSize = 20.sp, lineHeight = 26.sp),
    titleMedium = TextStyle(fontFamily = Body, fontWeight = FontWeight.SemiBold, fontSize = 16.sp, lineHeight = 22.sp),
    titleSmall = TextStyle(fontFamily = Body, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, lineHeight = 20.sp),
    bodyLarge = TextStyle(fontFamily = Body, fontWeight = FontWeight.Normal, fontSize = 16.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontFamily = Body, fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 21.sp),
    bodySmall = TextStyle(fontFamily = Body, fontWeight = FontWeight.Normal, fontSize = 12.sp, lineHeight = 17.sp),
    labelLarge = TextStyle(fontFamily = Body, fontWeight = FontWeight.Medium, fontSize = 14.sp, lineHeight = 20.sp),
    labelMedium = TextStyle(fontFamily = Body, fontWeight = FontWeight.Medium, fontSize = 12.sp, lineHeight = 16.sp),
)

@Composable
fun SteganorTheme(darkTheme: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        typography = SteganorTypography,
        content = content,
    )
}
