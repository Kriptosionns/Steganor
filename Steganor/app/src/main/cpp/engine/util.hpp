// Steganor engine - small shared helpers (byte order, secure wipe, OS random).
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace stg {

using Bytes = std::vector<uint8_t>;

// Wipe memory in a way the optimizer cannot remove.
void secure_zero(void* p, size_t n);
// Constant-time equality.
bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n);
// Fill from the OS CSPRNG (/dev/urandom). Returns false on failure.
bool random_bytes(uint8_t* out, size_t n);

inline uint32_t rotl32(uint32_t x, int c) { return (x << c) | (x >> (32 - c)); }
inline uint32_t load32le(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
inline void store32le(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
inline uint32_t load32be(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
inline void store32be(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
inline void store64be(uint8_t* p, uint64_t v) {
    store32be(p, (uint32_t)(v >> 32)); store32be(p + 4, (uint32_t)v);
}
inline void store64le(uint8_t* p, uint64_t v) {
    store32le(p, (uint32_t)v); store32le(p + 4, (uint32_t)(v >> 32));
}
inline uint64_t load64le(const uint8_t* p) {
    return (uint64_t)load32le(p) | ((uint64_t)load32le(p + 4) << 32);
}

// Fixed-size secret that wipes itself.
template <size_t N>
struct Secret {
    uint8_t v[N];
    Secret() { memset(v, 0, N); }
    ~Secret() { secure_zero(v, N); }
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
};

// Vector that wipes itself on destruction.
struct SecretBytes {
    Bytes b;
    SecretBytes() {}
    ~SecretBytes() { if (!b.empty()) secure_zero(b.data(), b.size()); }
    SecretBytes(const SecretBytes&) = delete;
    SecretBytes& operator=(const SecretBytes&) = delete;
};

}  // namespace stg
