package com.steganor.app.engine

import android.graphics.Bitmap
import java.text.Normalizer

enum class CipherMode(val id: Int, val title: String, val subtitle: String, val overheadBytes: Int) {
    CHACHA(
        1, "ChaCha20-Poly1305",
        "Direkomendasikan. Cepat, aman di semua perangkat, dan mendeteksi data yang diubah.", 32,
    ),
    AES(
        2, "AES-256-GCM",
        "Standar industri dengan autentikasi. Implementasi perangkat lunak.", 32,
    ),
    NONE(
        0, "Tanpa enkripsi",
        "Posisi bit tetap diacak dengan kata sandi, tetapi isi pesan tidak dirahasiakan.", 4,
    ),
}

enum class StealthTier(val label: String, val filled: Int, val note: String) {
    MAX("Maksimal", 5, "Perubahan sangat jarang dan tersebar di area bertekstur."),
    VERY_HIGH("Sangat tinggi", 4, "Perubahan jarang dan tersebar di area bertekstur."),
    HIGH("Tinggi", 3, "Cukup tersamar. Gambar lebih besar akan lebih aman."),
    FULL("Kapasitas penuh", 1, "Hampir seluruh kapasitas terpakai dan lebih mudah terdeteksi. Gunakan gambar lebih besar atau pesan lebih pendek."),
}

fun tierForK(k: Int): StealthTier = when {
    k >= 6 -> StealthTier.MAX
    k >= 4 -> StealthTier.VERY_HIGH
    k >= 2 -> StealthTier.HIGH
    else -> StealthTier.FULL
}

data class Capacity(val eligibleSamples: Long, val maxBytes: Long, val recommendedBytes: Long)

data class EmbedStats(
    val k: Int,
    val compressed: Boolean,
    val containerBytes: Long,
    val changed: Long,
    val pool: Long,
    val psnrDb: Double,
    val changeRatio: Double,
)

class StegException(val code: Int, message: String) : Exception(message)

object Steganor {
    const val MAX_PIXELS = 12_000_000
    const val MAX_MESSAGE_BYTES = 512 * 1024

    fun errorMessage(code: Int): String = when (code) {
        1 -> "Gambar atau input tidak valid."
        2 -> "Pesan melebihi batas 512 KB."
        3 -> "Gambar terlalu kecil atau terlalu mulus untuk pesan ini. Pilih foto yang lebih besar dan detail, atau perpendek pesan."
        4 -> "Kata sandi salah, atau gambar ini tidak berisi pesan Steganor. Pastikan gambar belum dikompres ulang (kirim sebagai file atau dokumen)."
        5 -> "Data pesan ditemukan tetapi rusak. Gambar kemungkinan sudah diedit atau dikompres ulang."
        6 -> "Pesan lolos autentikasi tetapi gagal dibuka."
        7 -> "Memori tidak cukup. Coba gambar yang lebih kecil."
        else -> "Terjadi kesalahan internal (kode $code)."
    }

    private fun passwordBytes(password: String): ByteArray =
        Normalizer.normalize(password, Normalizer.Form.NFKC).toByteArray(Charsets.UTF_8)

    fun capacity(bitmap: Bitmap): Capacity {
        val r = NativeEngine.nativeCapacity(bitmap)
        val status = r[0].toInt()
        if (status != 0) throw StegException(status, errorMessage(status))
        return Capacity(r[1], r[2], r[3])
    }

    /** Hides [message] in [bitmap] (modified in place). */
    fun embed(bitmap: Bitmap, message: String, password: String, cipher: CipherMode, compress: Boolean): EmbedStats {
        val stats = LongArray(8)
        val status = NativeEngine.nativeEmbed(
            bitmap, message.toByteArray(Charsets.UTF_8), passwordBytes(password), cipher.id, compress, stats,
        )
        if (status != 0) throw StegException(status, errorMessage(status))
        return EmbedStats(
            k = stats[0].toInt(),
            compressed = stats[1] != 0L,
            containerBytes = stats[2],
            changed = stats[3],
            pool = stats[4],
            psnrDb = stats[5] / 100.0,
            changeRatio = stats[6] / 1e9,
        )
    }

    fun extract(bitmap: Bitmap, password: String): String {
        val status = IntArray(1)
        val bytes = NativeEngine.nativeExtract(bitmap, passwordBytes(password), status)
        if (bytes == null) throw StegException(status[0], errorMessage(status[0]))
        return try {
            String(bytes, Charsets.UTF_8)
        } finally {
            bytes.fill(0)
        }
    }

    /** Largest matrix-embedding parameter that fits (0 = does not fit). Mirrors the engine's capacity maths. */
    fun estimateK(eligibleSamples: Long, messageBytes: Long, cipher: CipherMode): Int {
        if (messageBytes <= 0) return 0
        val bits = (messageBytes + cipher.overheadBytes) * 8
        var best = 0
        for (k in 1..10) {
            val groups = (bits + k - 1) / k
            val needed = groups * ((1L shl k) - 1)
            if (needed <= eligibleSamples) best = k
        }
        return best
    }

    fun selfTest(): Int = NativeEngine.nativeSelfTest()
    fun version(): String = NativeEngine.nativeVersion()
}
