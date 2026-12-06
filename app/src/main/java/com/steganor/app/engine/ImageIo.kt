package com.steganor.app.engine

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ColorSpace
import android.graphics.Matrix
import android.graphics.RectF
import android.media.ExifInterface
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File
import java.io.FileOutputStream
import kotlin.math.max
import kotlin.math.roundToInt

object ImageIo {

    class Loaded(val bitmap: Bitmap, val width: Int, val height: Int, val downscaled: Boolean)

    /**
     * Decodes [uri] into an opaque, sRGB, ARGB_8888 bitmap. Premultiplied alpha and colour-space
     * conversion would silently change low bits, so everything is normalised here first.
     * For decoding stego images pass allowDownscale = false (a resized image can never be decoded).
     */
    fun load(context: Context, uri: Uri, allowDownscale: Boolean, applyExif: Boolean): Loaded {
        val resolver = context.contentResolver
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        // decodeStream returns null when only bounds are requested, so check the stream itself.
        val boundsStream = resolver.openInputStream(uri) ?: throw StegException(1, "Gambar tidak dapat dibuka.")
        boundsStream.use { BitmapFactory.decodeStream(it, null, bounds) }
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) throw StegException(1, "Format gambar tidak dikenali.")

        var sample = 1
        while ((bounds.outWidth / sample).toLong() * (bounds.outHeight / sample) > Steganor.MAX_PIXELS) sample *= 2
        if (sample > 1 && !allowDownscale) {
            throw StegException(1, "Gambar terlalu besar (lebih dari 12 MP). Ini bukan hasil Steganor.")
        }

        val opts = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
            inScaled = false
        }
        val decoded = resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) }
            ?: throw StegException(1, "Gambar tidak dapat didekode.")

        val matrix = Matrix()
        if (applyExif) {
            val orientation = try {
                resolver.openInputStream(uri)?.use {
                    ExifInterface(it).getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)
                } ?: ExifInterface.ORIENTATION_NORMAL
            } catch (e: Exception) {
                ExifInterface.ORIENTATION_NORMAL
            }
            when (orientation) {
                ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.setScale(-1f, 1f)
                ExifInterface.ORIENTATION_ROTATE_180 -> matrix.setRotate(180f)
                ExifInterface.ORIENTATION_FLIP_VERTICAL -> { matrix.setRotate(180f); matrix.postScale(-1f, 1f) }
                ExifInterface.ORIENTATION_TRANSPOSE -> { matrix.setRotate(90f); matrix.postScale(-1f, 1f) }
                ExifInterface.ORIENTATION_ROTATE_90 -> matrix.setRotate(90f)
                ExifInterface.ORIENTATION_TRANSVERSE -> { matrix.setRotate(-90f); matrix.postScale(-1f, 1f) }
                ExifInterface.ORIENTATION_ROTATE_270 -> matrix.setRotate(-90f)
            }
        }
        val box = RectF(0f, 0f, decoded.width.toFloat(), decoded.height.toFloat())
        matrix.mapRect(box)
        matrix.postTranslate(-box.left, -box.top)
        val outW = max(1, box.width().roundToInt())
        val outH = max(1, box.height().roundToInt())

        val target = Bitmap.createBitmap(outW, outH, Bitmap.Config.ARGB_8888, false, ColorSpace.get(ColorSpace.Named.SRGB))
        val canvas = Canvas(target)
        canvas.drawColor(Color.WHITE)
        canvas.drawBitmap(decoded, matrix, null)
        decoded.recycle()
        return Loaded(target, outW, outH, sample > 1)
    }

    fun thumbnail(source: Bitmap, maxSide: Int): Bitmap {
        val scale = maxSide.toFloat() / max(source.width, source.height)
        if (scale >= 1f) return source.copy(Bitmap.Config.ARGB_8888, false)
        val w = max(1, (source.width * scale).roundToInt())
        val h = max(1, (source.height * scale).roundToInt())
        return Bitmap.createScaledBitmap(source, w, h, true)
    }

    fun savePng(bitmap: Bitmap, file: File) {
        FileOutputStream(file).use { out ->
            if (!bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)) throw StegException(8, "Gagal menyimpan PNG.")
        }
    }

    fun displayName(context: Context, uri: Uri): String? = try {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    } catch (e: Exception) {
        null
    }
}
