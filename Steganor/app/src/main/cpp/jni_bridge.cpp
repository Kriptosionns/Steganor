// JNI glue between Kotlin (com.steganor.app.engine.NativeEngine) and the C++ engine.
// Pixel data is accessed in place through AndroidBitmap_lockPixels (no copies of the image).
#include <jni.h>
#include <android/bitmap.h>
#include <cstring>

#include "engine/steganor.h"

namespace {

// RAII for a locked bitmap.
struct LockedBitmap {
    JNIEnv* env;
    jobject bmp;
    void* pixels = nullptr;
    AndroidBitmapInfo info{};
    bool locked = false;
    LockedBitmap(JNIEnv* e, jobject b) : env(e), bmp(b) {}
    bool lock() {
        if (!bmp) return false;
        if (AndroidBitmap_getInfo(env, bmp, &info) != ANDROID_BITMAP_RESULT_SUCCESS) return false;
        if (info.format != ANDROID_BITMAP_FORMAT_RGBA_8888) return false;
        if (AndroidBitmap_lockPixels(env, bmp, &pixels) != ANDROID_BITMAP_RESULT_SUCCESS || !pixels) return false;
        locked = true;
        return true;
    }
    ~LockedBitmap() { if (locked) AndroidBitmap_unlockPixels(env, bmp); }
};

// Copies a Java byte[] into native memory; wipes both copies when destroyed.
struct SecretArray {
    JNIEnv* env;
    jbyteArray arr;
    jbyte* data = nullptr;
    jsize len = 0;
    SecretArray(JNIEnv* e, jbyteArray a) : env(e), arr(a) {
        if (arr) {
            len = env->GetArrayLength(arr);
            data = env->GetByteArrayElements(arr, nullptr);
        }
    }
    ~SecretArray() {
        if (data) {
            volatile jbyte* v = data;
            for (jsize i = 0; i < len; i++) v[i] = 0;
            env->ReleaseByteArrayElements(arr, data, 0);  // copies the zeros back
        }
    }
    const uint8_t* bytes() const { return reinterpret_cast<const uint8_t*>(data); }
};

}  // namespace

extern "C" {

// returns [status, eligibleSamples, maxBytes, recommendedBytes]
JNIEXPORT jlongArray JNICALL
Java_com_steganor_app_engine_NativeEngine_nativeCapacity(JNIEnv* env, jobject, jobject bitmap) {
    jlongArray res = env->NewLongArray(4);
    if (!res) return nullptr;
    jlong v[4] = {STG_ERR_ARG, 0, 0, 0};
    LockedBitmap lb(env, bitmap);
    if (lb.lock()) {
        stg_capacity_t cap;
        memset(&cap, 0, sizeof(cap));
        int rc = stg_capacity(static_cast<const uint8_t*>(lb.pixels), lb.info.width, lb.info.height, lb.info.stride, &cap);
        v[0] = rc;
        if (rc == STG_OK) {
            v[1] = (jlong)cap.eligible_samples;
            v[2] = (jlong)cap.max_bytes;
            v[3] = (jlong)cap.recommended_bytes;
        }
    }
    env->SetLongArrayRegion(res, 0, 4, v);
    return res;
}

// stats (size >= 7): [k, compressed, containerBytes, changed, pool, psnrCentiDb, changePpb]
// message / password arrays are consumed (wiped) by this call.
JNIEXPORT jint JNICALL
Java_com_steganor_app_engine_NativeEngine_nativeEmbed(JNIEnv* env, jobject, jobject bitmap, jbyteArray message,
                                                      jbyteArray password, jint cipher, jboolean compress,
                                                      jlongArray stats) {
    SecretArray msg(env, message), pw(env, password);
    LockedBitmap lb(env, bitmap);
    if (!msg.data || !pw.data || !lb.lock()) return STG_ERR_ARG;
    stg_embed_stats_t st;
    memset(&st, 0, sizeof(st));
    int rc = stg_embed(static_cast<uint8_t*>(lb.pixels), lb.info.width, lb.info.height, lb.info.stride,
                       msg.bytes(), (size_t)msg.len, pw.bytes(), (size_t)pw.len, cipher, compress ? 1 : 0, &st);
    if (rc == STG_OK && stats && env->GetArrayLength(stats) >= 7) {
        jlong v[7] = {st.k, st.compressed, (jlong)st.container_bytes, (jlong)st.samples_changed, (jlong)st.samples_pool,
                      (jlong)(st.psnr_db * 100.0), (jlong)(st.change_ratio * 1e9)};
        env->SetLongArrayRegion(stats, 0, 7, v);
    }
    return rc;
}

// Returns the message bytes, or null with status[0] set to the error code.
JNIEXPORT jbyteArray JNICALL
Java_com_steganor_app_engine_NativeEngine_nativeExtract(JNIEnv* env, jobject, jobject bitmap, jbyteArray password,
                                                        jintArray status) {
    jint code = STG_ERR_ARG;
    jbyteArray result = nullptr;
    {
        SecretArray pw(env, password);
        LockedBitmap lb(env, bitmap);
        if (pw.data && lb.lock()) {
            uint8_t* out = nullptr;
            size_t n = 0;
            code = stg_extract(static_cast<const uint8_t*>(lb.pixels), lb.info.width, lb.info.height, lb.info.stride,
                               pw.bytes(), (size_t)pw.len, &out, &n);
            if (code == STG_OK) {
                result = env->NewByteArray((jsize)n);
                if (result) env->SetByteArrayRegion(result, 0, (jsize)n, reinterpret_cast<const jbyte*>(out));
                else code = STG_ERR_NOMEM;
                volatile uint8_t* v = out;
                for (size_t i = 0; i < n; i++) v[i] = 0;
                stg_free(out);
            }
        }
    }
    if (status) env->SetIntArrayRegion(status, 0, 1, &code);
    return result;
}

JNIEXPORT jint JNICALL
Java_com_steganor_app_engine_NativeEngine_nativeSelfTest(JNIEnv*, jobject) { return stg_self_test(); }

JNIEXPORT jstring JNICALL
Java_com_steganor_app_engine_NativeEngine_nativeVersion(JNIEnv* env, jobject) { return env->NewStringUTF(stg_version()); }

}  // extern "C"
