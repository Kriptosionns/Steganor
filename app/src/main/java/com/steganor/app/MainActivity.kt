package com.steganor.app

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import com.steganor.app.ui.SteganorApp
import com.steganor.app.ui.theme.SteganorTheme

class MainActivity : ComponentActivity() {

    private val vm: MainViewModel by viewModels()
    private var secure by mutableStateOf(true)

    override fun onCreate(savedInstanceState: Bundle?) {
        installSplashScreen()
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        secure = getSharedPreferences("steganor", MODE_PRIVATE).getBoolean("secure", true)
        applySecure(secure)
        if (savedInstanceState == null) handleIntent(intent)

        setContent {
            SteganorTheme {
                SteganorApp(
                    vm = vm,
                    secure = secure,
                    onSecureChange = { on ->
                        secure = on
                        getSharedPreferences("steganor", MODE_PRIVATE).edit().putBoolean("secure", on).apply()
                        applySecure(on)
                    },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    private fun applySecure(on: Boolean) {
        if (on) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    private fun handleIntent(incoming: Intent?) {
        val data = incoming ?: return
        if (data.action != Intent.ACTION_SEND || data.type?.startsWith("image/") != true) return
        val uri: Uri? = if (Build.VERSION.SDK_INT >= 33) {
            data.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            data.getParcelableExtra(Intent.EXTRA_STREAM)
        }
        if (uri != null) vm.onSharedImage(uri)
    }
}
