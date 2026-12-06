#include "crypto.hpp"

namespace stg {

// -------------------------------------------------------------- ChaCha20
#define QR(a, b, c, d)                 \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d, 8);  \
    c += d; b ^= c; b = rotl32(b, 7);

void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t s[16];
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) s[4 + i] = load32le(key + 4 * i);
    s[12] = counter;
    s[13] = load32le(nonce); s[14] = load32le(nonce + 4); s[15] = load32le(nonce + 8);
    uint32_t x[16];
    memcpy(x, s, sizeof(x));
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]) QR(x[1], x[5], x[9], x[13])
        QR(x[2], x[6], x[10], x[14]) QR(x[3], x[7], x[11], x[15])
        QR(x[0], x[5], x[10], x[15]) QR(x[1], x[6], x[11], x[12])
        QR(x[2], x[7], x[8], x[13]) QR(x[3], x[4], x[9], x[14])
    }
    for (int i = 0; i < 16; i++) store32le(out + 4 * i, x[i] + s[i]);
    secure_zero(s, sizeof(s)); secure_zero(x, sizeof(x));
}

void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                  const uint8_t* in, uint8_t* out, size_t len) {
    uint8_t ks[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(key, counter++, nonce, ks);
        size_t n = len - off < 64 ? len - off : 64;
        for (size_t i = 0; i < n; i++) out[off + i] = in[off + i] ^ ks[i];
        off += n;
    }
    secure_zero(ks, sizeof(ks));
}

// -------------------------------------------------------------- Poly1305
// 26-bit limb implementation (32-bit friendly, constant time).
namespace {
struct Poly1305 {
    uint32_t r[5], h[5], pad[4];
    size_t leftover;
    uint8_t buffer[16];

    explicit Poly1305(const uint8_t key[32]) {
        r[0] = (load32le(key + 0)) & 0x3ffffff;
        r[1] = (load32le(key + 3) >> 2) & 0x3ffff03;
        r[2] = (load32le(key + 6) >> 4) & 0x3ffc0ff;
        r[3] = (load32le(key + 9) >> 6) & 0x3f03fff;
        r[4] = (load32le(key + 12) >> 8) & 0x00fffff;
        for (int i = 0; i < 5; i++) h[i] = 0;
        for (int i = 0; i < 4; i++) pad[i] = load32le(key + 16 + 4 * i);
        leftover = 0;
    }
    ~Poly1305() { secure_zero(this, sizeof(*this)); }

    void blocks(const uint8_t* m, size_t bytes, uint32_t hibit) {
        const uint32_t r0 = r[0], r1 = r[1], r2 = r[2], r3 = r[3], r4 = r[4];
        const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
        uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];
        while (bytes >= 16) {
            h0 += (load32le(m + 0)) & 0x3ffffff;
            h1 += (load32le(m + 3) >> 2) & 0x3ffffff;
            h2 += (load32le(m + 6) >> 4) & 0x3ffffff;
            h3 += (load32le(m + 9) >> 6) & 0x3ffffff;
            h4 += (load32le(m + 12) >> 8) | hibit;
            uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
            uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
            uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
            uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
            uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
            uint32_t c;
            c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
            d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
            d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
            d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
            d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
            h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
            h1 += c;
            m += 16; bytes -= 16;
        }
        h[0] = h0; h[1] = h1; h[2] = h2; h[3] = h3; h[4] = h4;
    }

    void update(const uint8_t* m, size_t bytes) {
        if (leftover) {
            size_t want = 16 - leftover;
            if (want > bytes) want = bytes;
            memcpy(buffer + leftover, m, want);
            bytes -= want; m += want; leftover += want;
            if (leftover < 16) return;
            blocks(buffer, 16, 1u << 24);
            leftover = 0;
        }
        if (bytes >= 16) {
            size_t full = bytes & ~(size_t)15;
            blocks(m, full, 1u << 24);
            m += full; bytes -= full;
        }
        if (bytes) { memcpy(buffer, m, bytes); leftover = bytes; }
    }

    void finish(uint8_t mac[16]) {
        if (leftover) {
            buffer[leftover++] = 1;
            while (leftover < 16) buffer[leftover++] = 0;
            blocks(buffer, 16, 0);
        }
        uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4], c;
        c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
        c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
        c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
        c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
        c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
        uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
        uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
        uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
        uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
        uint32_t g4 = h4 + c - (1u << 26);
        uint32_t mask = (g4 >> 31) - 1;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;
        h0 = (h0 | (h1 << 26)) & 0xffffffff;
        h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff;
        h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
        h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff;
        uint64_t f;
        f = (uint64_t)h0 + pad[0]; h0 = (uint32_t)f;
        f = (uint64_t)h1 + pad[1] + (f >> 32); h1 = (uint32_t)f;
        f = (uint64_t)h2 + pad[2] + (f >> 32); h2 = (uint32_t)f;
        f = (uint64_t)h3 + pad[3] + (f >> 32); h3 = (uint32_t)f;
        store32le(mac + 0, h0); store32le(mac + 4, h1); store32le(mac + 8, h2); store32le(mac + 12, h3);
    }
};
}  // namespace

void poly1305_mac(const uint8_t key[32], const uint8_t* msg, size_t len, uint8_t tag[16]) {
    Poly1305 p(key);
    p.update(msg, len);
    p.finish(tag);
}

// -------------------------------------------------- AEAD (RFC 8439, sec 2.8)
static void aead_tag(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t aadlen,
                     const uint8_t* ct, size_t ctlen, uint8_t tag[16]) {
    uint8_t block0[64];
    chacha20_block(key, 0, nonce, block0);
    Poly1305 p(block0);
    static const uint8_t zeros[16] = {0};
    p.update(aad, aadlen);
    if (aadlen % 16) p.update(zeros, 16 - aadlen % 16);
    p.update(ct, ctlen);
    if (ctlen % 16) p.update(zeros, 16 - ctlen % 16);
    uint8_t lens[16];
    store64le(lens, aadlen);
    store64le(lens + 8, ctlen);
    p.update(lens, 16);
    p.finish(tag);
    secure_zero(block0, sizeof(block0));
}

void chacha20poly1305_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t aadlen,
                           const uint8_t* pt, size_t ptlen, uint8_t* ct, uint8_t tag[16]) {
    chacha20_xor(key, nonce, 1, pt, ct, ptlen);
    aead_tag(key, nonce, aad, aadlen, ct, ptlen, tag);
}

bool chacha20poly1305_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t aadlen,
                           const uint8_t* ct, size_t ctlen, const uint8_t tag[16], uint8_t* pt) {
    uint8_t calc[16];
    aead_tag(key, nonce, aad, aadlen, ct, ctlen, calc);
    bool ok = ct_equal(calc, tag, 16);
    if (ok) chacha20_xor(key, nonce, 1, ct, pt, ctlen);
    return ok;
}

// ---------------------------------------------------------- ChaChaStream
ChaChaStream::ChaChaStream(const uint8_t key[32], const uint8_t nonce[12])
    : counter_(0), pos_(64), bitbuf_(0), bitcnt_(0) {
    memcpy(key_, key, 32);
    memcpy(nonce_, nonce, 12);
    memset(buf_, 0, sizeof(buf_));
}
ChaChaStream::~ChaChaStream() {
    secure_zero(key_, sizeof(key_));
    secure_zero(buf_, sizeof(buf_));
}
void ChaChaStream::refill() {
    chacha20_block(key_, counter_++, nonce_, buf_);
    pos_ = 0;
}
uint32_t ChaChaStream::next32() {
    if (pos_ + 4 > 64) refill();
    uint32_t v = load32le(buf_ + pos_);
    pos_ += 4;
    return v;
}
uint32_t ChaChaStream::uniform(uint32_t n) {
    if (n <= 1) return 0;
    const uint64_t limit = (0x100000000ull / n) * n;  // reject x >= limit to avoid modulo bias
    uint32_t x;
    do { x = next32(); } while ((uint64_t)x >= limit);
    return x % n;
}
int ChaChaStream::bit() {
    if (bitcnt_ == 0) { bitbuf_ = next32(); bitcnt_ = 32; }
    int b = (int)(bitbuf_ & 1u);
    bitbuf_ >>= 1;
    bitcnt_--;
    return b;
}
void ChaChaStream::fill(uint8_t* out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (pos_ >= 64) refill();
        out[i] = buf_[pos_++];
    }
}

}  // namespace stg
