package com.steganor.app

import android.app.Application
import android.graphics.Bitmap
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.steganor.app.engine.Capacity
import com.steganor.app.engine.CipherMode
import com.steganor.app.engine.EmbedStats
import com.steganor.app.engine.ImageIo
import com.steganor.app.engine.StegException
import com.steganor.app.engine.Steganor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

class CoverInfo(
    val uri: Uri,
    val name: String,
    val width: Int,
    val height: Int,
    val downscaled: Boolean,
    val capacity: Capacity,
    val thumbnail: Bitmap,
)

class EncodeResult(
    val file: File,
    val preview: Bitmap,
    val stats: EmbedStats,
    val width: Int,
    val height: Int,
    val cipher: CipherMode,
)

class MainViewModel(app: Application) : AndroidViewModel(app) {

    var tab by mutableIntStateOf(0)

    // ---- Encode -------------------------------------------------------------------------
    var cover by mutableStateOf<CoverInfo?>(null); private set
    var analyzing by mutableStateOf(false); private set
    var message by mutableStateOf("")
    var password by mutableStateOf("")
    var cipher by mutableStateOf(CipherMode.CHACHA)
    var compress by mutableStateOf(true)
    var encodeBusy by mutableStateOf(false); private set
    var encodeError by mutableStateOf<String?>(null); private set
    var result by mutableStateOf<EncodeResult?>(null); private set

    // ---- Decode -------------------------------------------------------------------------
    var decodeUri by mutableStateOf<Uri?>(null); private set
    var decodeName by mutableStateOf<String?>(null); private set
    var decodePassword by mutableStateOf("")
    var decodeBusy by mutableStateOf(false); private set
    var decodeError by mutableStateOf<String?>(null); private set
    var decodedText by mutableStateOf<String?>(null); private set

    // ---- Misc ---------------------------------------------------------------------------
    var notice by mutableStateOf<String?>(null); private set
    var selfTestText by mutableStateOf<String?>(null); private set
    var selfTestBusy by mutableStateOf(false); private set

    private val ctx get() = getApplication<Application>()
    private fun shareDir(): File = File(ctx.cacheDir, "share").apply { mkdirs() }
    private fun cleanShareDir() { shareDir().listFiles()?.forEach { it.delete() } }

    private fun describe(e: Throwable): String = when (e) {
        is StegException -> e.message ?: Steganor.errorMessage(e.code)
        is OutOfMemoryError -> Steganor.errorMessage(7)
        else -> "Terjadi kesalahan: ${e.message ?: e.javaClass.simpleName}"
    }

    fun consumeNotice() { notice = null }

    // ---- Encode actions -----------------------------------------------------------------
    fun onCoverPicked(uri: Uri) {
        encodeError = null
        discardResult()
        analyzing = true
        viewModelScope.launch {
            try {
                val info = withContext(Dispatchers.Default) {
                    val loaded = ImageIo.load(ctx, uri, allowDownscale = true, applyExif = true)
                    try {
                        val cap = Steganor.capacity(loaded.bitmap)
                        val thumb = ImageIo.thumbnail(loaded.bitmap, 720)
                        CoverInfo(
                            uri, ImageIo.displayName(ctx, uri) ?: "gambar", loaded.width, loaded.height,
                            loaded.downscaled, cap, thumb,
                        )
                    } finally {
                        loaded.bitmap.recycle()
                    }
                }
                cover = info
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                cover = null
                encodeError = describe(e)
            } finally {
                analyzing = false
            }
        }
    }

    fun embed() {
        val c = cover ?: return
        if (encodeBusy) return
        encodeBusy = true
        encodeError = null
        val msg = message
        val pw = password
        val mode = cipher
        val comp = compress
        viewModelScope.launch {
            try {
                val res = withContext(Dispatchers.Default) {
                    cleanShareDir()
                    val loaded = ImageIo.load(ctx, c.uri, allowDownscale = true, applyExif = true)
                    try {
                        val stats = Steganor.embed(loaded.bitmap, msg, pw, mode, comp)
                        val file = File(shareDir(), "steganor_${System.currentTimeMillis()}.png")
                        ImageIo.savePng(loaded.bitmap, file)
                        EncodeResult(file, ImageIo.thumbnail(loaded.bitmap, 720), stats, loaded.width, loaded.height, mode)
                    } finally {
                        loaded.bitmap.recycle()
                    }
                }
                result = res
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                encodeError = describe(e)
            } finally {
                encodeBusy = false
            }
        }
    }

    private fun discardResult() {
        // Previews are small (<= 720 px) and may still be on screen for one more frame: let the GC free them.
        result = null
    }

    /** Clears the finished result and the sensitive inputs. */
    fun startOver() {
        discardResult()
        cleanShareDir()
        message = ""
        password = ""
        encodeError = null
    }

    fun saveResultTo(target: Uri) {
        val r = result ?: return
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    ctx.contentResolver.openOutputStream(target, "w")?.use { out ->
                        r.file.inputStream().use { it.copyTo(out) }
                    } ?: throw StegException(8, "Tidak dapat menulis ke lokasi yang dipilih.")
                }
                notice = "Gambar disimpan."
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                notice = describe(e)
            }
        }
    }

    // ---- Decode actions -----------------------------------------------------------------
    fun onDecodeImagePicked(uri: Uri) {
        decodeUri = uri
        decodeName = ImageIo.displayName(ctx, uri) ?: "gambar"
        decodedText = null
        decodeError = null
    }

    fun onSharedImage(uri: Uri) {
        tab = 1
        onDecodeImagePicked(uri)
    }

    fun extract() {
        val uri = decodeUri ?: return
        if (decodeBusy) return
        decodeBusy = true
        decodeError = null
        decodedText = null
        val pw = decodePassword
        viewModelScope.launch {
            try {
                val text = withContext(Dispatchers.Default) {
                    val loaded = ImageIo.load(ctx, uri, allowDownscale = false, applyExif = false)
                    try {
                        Steganor.extract(loaded.bitmap, pw)
                    } finally {
                        loaded.bitmap.recycle()
                    }
                }
                decodedText = text
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                decodeError = describe(e)
            } finally {
                decodeBusy = false
            }
        }
    }

    fun clearDecode() {
        decodedText = null
        decodePassword = ""
        decodeError = null
        decodeUri = null
        decodeName = null
    }

    // ---- Self test ----------------------------------------------------------------------
    fun runSelfTest() {
        if (selfTestBusy) return
        selfTestBusy = true
        selfTestText = null
        viewModelScope.launch {
            val started = System.nanoTime()
            val code = withContext(Dispatchers.Default) { Steganor.selfTest() }
            val ms = (System.nanoTime() - started) / 1_000_000
            selfTestText = if (code == 0) "Lulus (${ms} ms)" else "Gagal, kode $code"
            selfTestBusy = false
        }
    }

    override fun onCleared() {
        cleanShareDir()
        super.onCleared()
    }
}
