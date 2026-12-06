#include "crypto.hpp"

namespace stg {

// ---------------------------------------------------------------- SHA-256
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

void Sha256::reset() {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(h, iv, sizeof(h));
    total = 0;
    fill = 0;
}

void Sha256::block(const uint8_t* p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = load32be(p + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void Sha256::update(const uint8_t* data, size_t len) {
    total += len;
    if (fill) {
        size_t take = 64 - fill;
        if (take > len) take = len;
        memcpy(buf + fill, data, take);
        fill += take; data += take; len -= take;
        if (fill == 64) { block(buf); fill = 0; }
    }
    while (len >= 64) { block(data); data += 64; len -= 64; }
    if (len) { memcpy(buf, data, len); fill = len; }
}

void Sha256::final(uint8_t out[32]) {
    uint64_t bits = total * 8;
    uint8_t pad = 0x80;
    update(&pad, 1);
    uint8_t zero = 0;
    while (fill != 56) update(&zero, 1);
    uint8_t lenb[8];
    store64be(lenb, bits);
    update(lenb, 8);
    for (int i = 0; i < 8; i++) store32be(out + 4 * i, h[i]);
    secure_zero(buf, sizeof(buf));
    reset();
}

void sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    Sha256 s;
    s.update(data, len);
    s.final(out);
}

// ------------------------------------------------------------------ HMAC
void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen, uint8_t out[32]) {
    uint8_t k0[64];
    memset(k0, 0, sizeof(k0));
    if (klen > 64) sha256(key, klen, k0); else if (klen) memcpy(k0, key, klen);
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) { ipad[i] = k0[i] ^ 0x36; opad[i] = k0[i] ^ 0x5c; }
    uint8_t inner[32];
    Sha256 s;
    s.update(ipad, 64);
    if (mlen) s.update(msg, mlen);
    s.final(inner);
    s.update(opad, 64);
    s.update(inner, 32);
    s.final(out);
    secure_zero(k0, 64); secure_zero(ipad, 64); secure_zero(opad, 64); secure_zero(inner, 32);
}

void hkdf_expand(const uint8_t prk[32], const uint8_t* info, size_t infolen, uint8_t* out, size_t outlen) {
    uint8_t t[32];
    size_t tlen = 0, done = 0;
    uint8_t counter = 1;
    Bytes msg;
    while (done < outlen) {
        msg.assign(t, t + tlen);
        msg.insert(msg.end(), info, info + infolen);
        msg.push_back(counter++);
        hmac_sha256(prk, 32, msg.data(), msg.size(), t);
        tlen = 32;
        size_t take = outlen - done < 32 ? outlen - done : 32;
        memcpy(out + done, t, take);
        done += take;
    }
    secure_zero(t, 32);
    if (!msg.empty()) secure_zero(msg.data(), msg.size());
}

void pbkdf2_hmac_sha256(const uint8_t* pw, size_t pwlen, const uint8_t* salt, size_t saltlen,
                        uint32_t iterations, uint8_t* out, size_t outlen) {
    Bytes s(salt, salt + saltlen);
    s.resize(saltlen + 4);
    uint32_t block = 1;
    size_t done = 0;
    while (done < outlen) {
        store32be(s.data() + saltlen, block++);
        uint8_t u[32], t[32];
        hmac_sha256(pw, pwlen, s.data(), s.size(), u);
        memcpy(t, u, 32);
        for (uint32_t i = 1; i < iterations; i++) {
            hmac_sha256(pw, pwlen, u, 32, u);
            for (int j = 0; j < 32; j++) t[j] ^= u[j];
        }
        size_t take = outlen - done < 32 ? outlen - done : 32;
        memcpy(out + done, t, take);
        done += take;
        secure_zero(u, 32); secure_zero(t, 32);
    }
}

// ---------------------------------------------------------------- scrypt
static void salsa20_8(uint32_t B[16]) {
    uint32_t x[16];
    memcpy(x, B, 64);
    for (int i = 0; i < 8; i += 2) {
        x[4] ^= rotl32(x[0] + x[12], 7);   x[8] ^= rotl32(x[4] + x[0], 9);
        x[12] ^= rotl32(x[8] + x[4], 13);  x[0] ^= rotl32(x[12] + x[8], 18);
        x[9] ^= rotl32(x[5] + x[1], 7);    x[13] ^= rotl32(x[9] + x[5], 9);
        x[1] ^= rotl32(x[13] + x[9], 13);  x[5] ^= rotl32(x[1] + x[13], 18);
        x[14] ^= rotl32(x[10] + x[6], 7);  x[2] ^= rotl32(x[14] + x[10], 9);
        x[6] ^= rotl32(x[2] + x[14], 13);  x[10] ^= rotl32(x[6] + x[2], 18);
        x[3] ^= rotl32(x[15] + x[11], 7);  x[7] ^= rotl32(x[3] + x[15], 9);
        x[11] ^= rotl32(x[7] + x[3], 13);  x[15] ^= rotl32(x[11] + x[7], 18);
        x[1] ^= rotl32(x[0] + x[3], 7);    x[2] ^= rotl32(x[1] + x[0], 9);
        x[3] ^= rotl32(x[2] + x[1], 13);   x[0] ^= rotl32(x[3] + x[2], 18);
        x[6] ^= rotl32(x[5] + x[4], 7);    x[7] ^= rotl32(x[6] + x[5], 9);
        x[4] ^= rotl32(x[7] + x[6], 13);   x[5] ^= rotl32(x[4] + x[7], 18);
        x[11] ^= rotl32(x[10] + x[9], 7);  x[8] ^= rotl32(x[11] + x[10], 9);
        x[9] ^= rotl32(x[8] + x[11], 13);  x[10] ^= rotl32(x[9] + x[8], 18);
        x[12] ^= rotl32(x[15] + x[14], 7); x[13] ^= rotl32(x[12] + x[15], 9);
        x[14] ^= rotl32(x[13] + x[12], 13); x[15] ^= rotl32(x[14] + x[13], 18);
    }
    for (int i = 0; i < 16; i++) B[i] += x[i];
}

// B: 128*r bytes as 32*r words; Y: scratch of the same size.
static void blockmix(uint32_t* B, uint32_t* Y, uint32_t r) {
    uint32_t X[16];
    memcpy(X, &B[(2 * r - 1) * 16], 64);
    for (uint32_t i = 0; i < 2 * r; i++) {
        for (int j = 0; j < 16; j++) X[j] ^= B[i * 16 + j];
        salsa20_8(X);
        memcpy(&Y[i * 16], X, 64);
    }
    for (uint32_t i = 0; i < r; i++) memcpy(&B[i * 16], &Y[(2 * i) * 16], 64);
    for (uint32_t i = 0; i < r; i++) memcpy(&B[(i + r) * 16], &Y[(2 * i + 1) * 16], 64);
    secure_zero(X, sizeof(X));
}

bool scrypt(const uint8_t* pw, size_t pwlen, const uint8_t* salt, size_t saltlen,
            uint64_t N, uint32_t r, uint32_t p, uint8_t* out, size_t outlen) {
    if (N < 2 || (N & (N - 1)) != 0 || r == 0 || p == 0) return false;
    if (N > (1ull << 20) || r > 32 || p > 16) return false;
    const size_t blen = 128 * (size_t)r;
    try {
        SecretBytes B, V, Y;
        B.b.resize(blen * p);
        pbkdf2_hmac_sha256(pw, pwlen, salt, saltlen, 1, B.b.data(), B.b.size());
        V.b.resize(blen * (size_t)N);
        Y.b.resize(blen);
        std::vector<uint32_t> X(blen / 4);
        for (uint32_t pi = 0; pi < p; pi++) {
            uint8_t* chunk = B.b.data() + pi * blen;
            for (size_t i = 0; i < blen / 4; i++) X[i] = load32le(chunk + 4 * i);
            uint32_t* Yw = reinterpret_cast<uint32_t*>(Y.b.data());
            for (uint64_t i = 0; i < N; i++) {
                memcpy(V.b.data() + (size_t)i * blen, X.data(), blen);
                blockmix(X.data(), Yw, r);
            }
            for (uint64_t i = 0; i < N; i++) {
                uint64_t j = (((uint64_t)X[(2 * r - 1) * 16 + 1] << 32) | X[(2 * r - 1) * 16]) & (N - 1);
                const uint32_t* Vj = reinterpret_cast<const uint32_t*>(V.b.data() + (size_t)j * blen);
                for (size_t k = 0; k < blen / 4; k++) X[k] ^= Vj[k];
                blockmix(X.data(), Yw, r);
            }
            for (size_t i = 0; i < blen / 4; i++) store32le(chunk + 4 * i, X[i]);
        }
        secure_zero(X.data(), X.size() * 4);
        pbkdf2_hmac_sha256(pw, pwlen, B.b.data(), B.b.size(), 1, out, outlen);
        return true;
    } catch (...) {
        return false;
    }
}

}  // namespace stg
