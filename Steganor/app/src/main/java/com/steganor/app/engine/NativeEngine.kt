package com.steganor.app.engine

import android.graphics.Bitmap

/**
 * Thin JNI surface of the C++ engine (see app/src/main/cpp). Pixels are modified in place on the
 * given ARGB_8888 bitmap. Byte arrays passed in are wiped by the native side after use.
 */
object NativeEngine {
    init {
        System.loadLibrary("steganor")
    }

    /** Returns [status, eligibleSamples, maxBytes, recommendedBytes]. */
    external fun nativeCapacity(bitmap: Bitmap): LongArray

    /** stats = [k, compressed, containerBytes, changed, pool, psnrCentiDb, changePpb]. Returns status code. */
    external fun nativeEmbed(
        bitmap: Bitmap,
        message: ByteArray,
        password: ByteArray,
        cipher: Int,
        compress: Boolean,
        stats: LongArray,
    ): Int

    /** Returns the hidden bytes, or null with status[0] holding the error code. */
    external fun nativeExtract(bitmap: Bitmap, password: ByteArray, status: IntArray): ByteArray?

    external fun nativeSelfTest(): Int
    external fun nativeVersion(): String
}
