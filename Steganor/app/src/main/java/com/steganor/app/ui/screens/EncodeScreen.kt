package com.steganor.app.ui.screens

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import com.steganor.app.EncodeResult
import com.steganor.app.MainViewModel
import com.steganor.app.engine.CipherMode
import com.steganor.app.engine.Steganor
import com.steganor.app.engine.tierForK
import com.steganor.app.ui.components.ChoiceRow
import com.steganor.app.ui.components.Header
import com.steganor.app.ui.components.NoticeBox
import com.steganor.app.ui.components.NoticeTone
import com.steganor.app.ui.components.PasswordField
import com.steganor.app.ui.components.PrimaryButton
import com.steganor.app.ui.components.SecondaryButton
import com.steganor.app.ui.components.SectionTitle
import com.steganor.app.ui.components.StatRow
import com.steganor.app.ui.components.StealthMeter
import com.steganor.app.ui.components.StrengthBar
import com.steganor.app.ui.components.formatBytes
import com.steganor.app.ui.components.passwordStrength
import java.io.File
import java.util.Locale

@Composable
fun EncodeScreen(vm: MainViewModel) {
    val context = LocalContext.current
    val pickCover = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) vm.onCoverPicked(uri)
    }
    val saveResult = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("image/png")) { uri: Uri? ->
        if (uri != null) vm.saveResultTo(uri)
    }

    Column(
        Modifier
            .verticalScroll(rememberScrollState())
            .imePadding()
            .padding(horizontal = 22.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        Header()
        val result = vm.result
        if (result != null) {
            ResultSection(
                result = result,
                onSave = { saveResult.launch("steganor_${System.currentTimeMillis() / 1000}.png") },
                onShare = { shareFile(context, result.file) },
                onStartOver = { vm.startOver() },
            )
        } else {
            FormSection(vm, onPick = { pickCover.launch(arrayOf("image/*")) })
        }
    }
}

@Composable
private fun FormSection(vm: MainViewModel, onPick: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(20.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Sembunyikan pesan", style = MaterialTheme.typography.headlineMedium, color = MaterialTheme.colorScheme.onBackground)
            Text(
                "Pesan dienkripsi lalu disisipkan ke area bertekstur pada foto. Hasilnya berupa PNG tanpa metadata.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        // --- Cover image -------------------------------------------------------------
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            SectionTitle("Gambar sampul", "Foto yang detail dan tidak terlalu mulus menyamarkan pesan lebih baik.")
            val cover = vm.cover
            val shape = RoundedCornerShape(14.dp)
            if (cover == null) {
                Box(
                    Modifier
                        .fillMaxWidth()
                        .height(120.dp)
                        .clip(shape)
                        .border(1.dp, MaterialTheme.colorScheme.outline, shape)
                        .clickable(enabled = !vm.analyzing, onClick = onPick),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        if (vm.analyzing) "Menganalisis gambar..." else "Pilih gambar",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                if (vm.analyzing) LinearProgressIndicator(Modifier.fillMaxWidth())
            } else {
                Image(
                    bitmap = cover.thumbnail.asImageBitmap(),
                    contentDescription = "Pratinjau gambar sampul",
                    contentScale = ContentScale.Crop,
                    modifier = Modifier.fillMaxWidth().height(190.dp).clip(shape),
                )
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(cover.name, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onBackground, maxLines = 1)
                        Text(
                            "${cover.width} x ${cover.height} px, muat hingga ${formatBytes(cover.capacity.maxBytes)}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    TextButton(onClick = onPick, enabled = !vm.analyzing && !vm.encodeBusy) { Text("Ganti") }
                }
                if (cover.downscaled) {
                    NoticeBox("Gambar sangat besar sehingga diperkecil ke batas 12 MP.", NoticeTone.Warning)
                }
                if (cover.capacity.maxBytes < 64) {
                    NoticeBox("Gambar ini terlalu kecil atau terlalu mulus untuk menyimpan pesan. Pilih foto lain.", NoticeTone.Error)
                }
            }
        }

        // --- Message -----------------------------------------------------------------
        val messageBytes = remember(vm.message) { vm.message.toByteArray(Charsets.UTF_8).size.toLong() }
        val cover = vm.cover
        val k = if (cover != null) Steganor.estimateK(cover.capacity.eligibleSamples, messageBytes, vm.cipher) else 0
        val fits = cover != null && messageBytes in 1..Steganor.MAX_MESSAGE_BYTES.toLong() && k > 0
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            SectionTitle("Pesan")
            OutlinedTextField(
                value = vm.message,
                onValueChange = { vm.message = it },
                placeholder = { Text("Tulis pesan rahasia") },
                modifier = Modifier.fillMaxWidth().heightIn(min = 130.dp),
                shape = RoundedCornerShape(12.dp),
            )
            if (cover != null && messageBytes > 0) {
                if (k == 0) {
                    NoticeBox("Pesan terlalu panjang untuk gambar ini. Perpendek pesan atau pilih gambar yang lebih besar.", NoticeTone.Error)
                } else {
                    val tier = tierForK(k)
                    StealthMeter(tier.filled, "Perkiraan penyamaran: ${tier.label}")
                    Text(tier.note, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Text(
                "${formatBytes(messageBytes)} dari maksimal ${formatBytes(Steganor.MAX_MESSAGE_BYTES.toLong())}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        // --- Protection --------------------------------------------------------------
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            SectionTitle("Perlindungan", "Kata sandi yang sama diperlukan untuk mengekstrak pesan.")
            val (level, label) = passwordStrength(vm.password)
            PasswordField(vm.password, { vm.password = it }, "Kata sandi")
            StrengthBar(level, label)
            Spacer(Modifier.height(2.dp))
            CipherMode.values().forEach { mode ->
                ChoiceRow(vm.cipher == mode, mode.title, mode.subtitle, onClick = { vm.cipher = mode })
            }
            Row(Modifier.fillMaxWidth().padding(top = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Kompres pesan", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onBackground)
                    Text(
                        "Pesan lebih kecil berarti lebih sedikit piksel yang diubah.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.width(12.dp))
                Switch(checked = vm.compress, onCheckedChange = { vm.compress = it })
            }
        }

        vm.encodeError?.let { NoticeBox(it, NoticeTone.Error) }
        if (vm.encodeBusy) {
            LinearProgressIndicator(Modifier.fillMaxWidth())
            Text(
                "Menurunkan kunci, mengacak posisi, dan menyisipkan pesan. Ini bisa memakan beberapa detik.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        PrimaryButton(
            text = "Sembunyikan pesan",
            onClick = { vm.embed() },
            enabled = fits && vm.password.isNotEmpty(),
            busy = vm.encodeBusy,
        )
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun ResultSection(result: EncodeResult, onSave: () -> Unit, onShare: () -> Unit, onStartOver: () -> Unit) {
    val stats = result.stats
    val tier = tierForK(stats.k)
    val locale = Locale.getDefault()
    val totalSamples = result.width.toLong() * result.height * 3
    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Pesan tersembunyi", style = MaterialTheme.typography.headlineMedium, color = MaterialTheme.colorScheme.onBackground)
            Text(
                "Simpan gambar di bawah ini. Tanpa kata sandi, pesan tidak dapat dibaca.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Image(
            bitmap = result.preview.asImageBitmap(),
            contentDescription = "Pratinjau gambar hasil",
            contentScale = ContentScale.Crop,
            modifier = Modifier.fillMaxWidth().height(200.dp).clip(RoundedCornerShape(14.dp)),
        )
        StealthMeter(tier.filled, "Penyamaran: ${tier.label}")
        Column {
            StatRow("Ukuran gambar", "${result.width} x ${result.height} px")
            StatRow("File PNG", formatBytes(result.file.length()))
            StatRow(
                "Piksel diubah",
                "%,d dari %,d sampel warna (%.4f%%)".format(locale, stats.changed, totalSamples, stats.changeRatio * 100),
            )
            StatRow("Kemiripan (PSNR)", "%.1f dB".format(locale, stats.psnrDb))
            StatRow("Enkripsi", result.cipher.title)
            StatRow("Kompresi", if (stats.compressed) "Aktif" else "Tidak dipakai")
        }
        NoticeBox(
            "Kirim sebagai File atau Dokumen. Aplikasi chat yang mengirim sebagai foto akan mengompres ulang gambar dan merusak pesan.",
            NoticeTone.Warning,
        )
        PrimaryButton("Simpan PNG", onSave)
        SecondaryButton("Bagikan sebagai file", onShare, Modifier.fillMaxWidth())
        TextButton(onClick = onStartOver, modifier = Modifier.fillMaxWidth()) { Text("Mulai baru") }
    }
}

private fun shareFile(context: Context, file: File) {
    val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", file)
    val send = Intent(Intent.ACTION_SEND).apply {
        type = "image/png"
        putExtra(Intent.EXTRA_STREAM, uri)
        clipData = android.content.ClipData.newRawUri("", uri)
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    context.startActivity(Intent.createChooser(send, "Bagikan sebagai file"))
}
