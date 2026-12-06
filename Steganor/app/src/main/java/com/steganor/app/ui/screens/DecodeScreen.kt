package com.steganor.app.ui.screens

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.steganor.app.MainViewModel
import com.steganor.app.ui.components.Header
import com.steganor.app.ui.components.NoticeBox
import com.steganor.app.ui.components.NoticeTone
import com.steganor.app.ui.components.PasswordField
import com.steganor.app.ui.components.PrimaryButton
import com.steganor.app.ui.components.SecondaryButton
import com.steganor.app.ui.components.SectionTitle

@Composable
fun DecodeScreen(vm: MainViewModel) {
    val context = LocalContext.current
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) vm.onDecodeImagePicked(uri)
    }
    val shape = RoundedCornerShape(14.dp)

    Column(
        Modifier
            .verticalScroll(rememberScrollState())
            .imePadding()
            .padding(horizontal = 22.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        Header()
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Ekstrak pesan", style = MaterialTheme.typography.headlineMedium, color = MaterialTheme.colorScheme.onBackground)
            Text(
                "Pilih gambar hasil Steganor dan masukkan kata sandi yang dipakai saat menyembunyikan pesan.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            SectionTitle("Gambar", "Gunakan file PNG asli. Foto yang sudah dikompres ulang tidak bisa dibaca.")
            val name = vm.decodeName
            if (name == null) {
                Box(
                    Modifier
                        .fillMaxWidth()
                        .height(96.dp)
                        .clip(shape)
                        .border(1.dp, MaterialTheme.colorScheme.outline, shape)
                        .clickable { pick.launch(arrayOf("image/*")) },
                    contentAlignment = Alignment.Center,
                ) {
                    Text("Pilih gambar", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
                }
            } else {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        name,
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onBackground,
                        maxLines = 1,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = { pick.launch(arrayOf("image/*")) }, enabled = !vm.decodeBusy) { Text("Ganti") }
                }
            }
        }

        PasswordField(vm.decodePassword, { vm.decodePassword = it }, "Kata sandi")

        vm.decodeError?.let { NoticeBox(it, NoticeTone.Error) }
        if (vm.decodeBusy) {
            LinearProgressIndicator(Modifier.fillMaxWidth())
        }
        PrimaryButton(
            text = "Ekstrak pesan",
            onClick = { vm.extract() },
            enabled = vm.decodeUri != null && vm.decodePassword.isNotEmpty(),
            busy = vm.decodeBusy,
        )

        val text = vm.decodedText
        if (text != null) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                SectionTitle("Pesan tersembunyi")
                SelectionContainer {
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .clip(shape)
                            .border(1.dp, MaterialTheme.colorScheme.primary, shape)
                            .padding(16.dp),
                    ) {
                        Text(text, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onBackground)
                    }
                }
                SecondaryButton(
                    "Salin pesan",
                    onClick = { copySensitive(context, text) },
                    modifier = Modifier.fillMaxWidth(),
                )
                TextButton(onClick = { vm.clearDecode() }, modifier = Modifier.fillMaxWidth()) { Text("Bersihkan layar") }
            }
        }
    }
}

private fun copySensitive(context: Context, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText("Steganor", text)
    if (Build.VERSION.SDK_INT >= 33) {
        clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
    }
    clipboard.setPrimaryClip(clip)
}
