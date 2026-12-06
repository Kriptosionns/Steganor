package com.steganor.app.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import com.steganor.app.MainViewModel
import com.steganor.app.ui.screens.AboutScreen
import com.steganor.app.ui.screens.DecodeScreen
import com.steganor.app.ui.screens.EncodeScreen

private class Destination(val label: String, val icon: ImageVector)

private val destinations = listOf(
    Destination("Sembunyikan", Icons.Filled.Lock),
    Destination("Ekstrak", Icons.Filled.Search),
    Destination("Info", Icons.Filled.Info),
)

@Composable
fun SteganorApp(vm: MainViewModel, secure: Boolean, onSecureChange: (Boolean) -> Unit) {
    val snackbar = remember { SnackbarHostState() }
    val notice = vm.notice
    LaunchedEffect(notice) {
        if (notice != null) {
            snackbar.showSnackbar(notice)
            vm.consumeNotice()
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        snackbarHost = { SnackbarHost(snackbar) },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                destinations.forEachIndexed { index, d ->
                    NavigationBarItem(
                        selected = vm.tab == index,
                        onClick = { vm.tab = index },
                        icon = { Icon(d.icon, contentDescription = null) },
                        label = { Text(d.label) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = MaterialTheme.colorScheme.onPrimaryContainer,
                            selectedTextColor = MaterialTheme.colorScheme.onBackground,
                            indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                            unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        ),
                    )
                }
            }
        },
    ) { inner ->
        Box(Modifier.padding(inner).fillMaxSize()) {
            when (vm.tab) {
                0 -> EncodeScreen(vm)
                1 -> DecodeScreen(vm)
                else -> AboutScreen(vm, secure, onSecureChange)
            }
        }
    }
}
