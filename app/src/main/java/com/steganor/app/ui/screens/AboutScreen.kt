package com.steganor.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.steganor.app.MainViewModel
import com.steganor.app.engine.Steganor
import com.steganor.app.ui.components.Header
import com.steganor.app.ui.components.SecondaryButton
import com.steganor.app.ui.components.SectionTitle
import com.steganor.app.ui.components.StatRow

@Composable
fun AboutScreen(vm: MainViewModel, secure: Boolean, onSecureChange: (Boolean) -> Unit) {
    Column(
        Modifier
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 22.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        Header()
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Cara kerja", style = MaterialTheme.typography.headlineMedium, color = MaterialTheme.colorScheme.onBackground)
            Text(
                "Steganor menyembunyikan teks di dalam gambar dengan cara yang sulit dibedakan dari foto aslinya.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        Principle(
            "Hanya area bertekstur",
            "Peta tekstur dihitung dari 6 bit atas setiap warna. Area mulus tempat perubahan mudah terlihat tidak pernah disentuh.",
        )
        Principle(
            "Perubahan seminimal mungkin",
            "Pengkodean matriks Hamming mengubah paling banyak satu sampel untuk setiap kelompok, dan hanya sebesar plus atau minus satu tingkat warna.",
        )
        Principle(
            "Posisi diacak dengan kunci",
            "Kata sandi diproses dengan scrypt yang memakan memori, lalu mengacak posisi bit. Kunci terikat pada gambar, sehingga pola berbeda di setiap gambar.",
        )
        Principle(
            "Data tampak acak",
            "Pesan dikompres, dienkripsi dengan AEAD, lalu diputihkan dengan aliran kunci. Header juga terenkripsi dan tidak memiliki tanda pengenal tetap.",
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            SectionTitle("Privasi")
            Text(
                "Aplikasi ini tidak meminta izin apa pun, termasuk internet. Gambar dan pesan diproses sepenuhnya di perangkat.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Blokir tangkapan layar", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onBackground)
                    Text(
                        "Menyembunyikan isi aplikasi dari tangkapan layar dan daftar aplikasi terbaru.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.width(12.dp))
                Switch(checked = secure, onCheckedChange = onSecureChange)
            }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            SectionTitle("Mesin")
            StatRow("Versi", Steganor.version())
            StatRow("Uji mandiri", vm.selfTestText ?: if (vm.selfTestBusy) "Berjalan..." else "Belum dijalankan")
            SecondaryButton("Jalankan uji mandiri", onClick = { vm.runSelfTest() }, modifier = Modifier.fillMaxWidth(), enabled = !vm.selfTestBusy)
            Text(
                "Uji mandiri memeriksa SHA-256, HMAC, HKDF, scrypt, ChaCha20-Poly1305 dan AES-256-GCM dengan vektor uji, lalu menyisipkan dan mengekstrak pesan pada gambar sintetis.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            SectionTitle("Batasan")
            Text(
                "Steganografi menyembunyikan keberadaan pesan, bukan menjamin ia tak terdeteksi oleh analisis forensik yang kuat. Jangan membagikan gambar sampul yang sama dengan hasilnya, dan gunakan kata sandi panjang.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun Principle(title: String, body: String) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onBackground)
        Text(body, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
