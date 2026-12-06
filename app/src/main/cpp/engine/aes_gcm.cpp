#include "crypto.hpp"

namespace stg {
namespace {

struct SBox {
    uint8_t s[256];
    SBox() {
        // Generate the AES S-box from its algebraic definition (inverse in GF(2^8) + affine map).
        uint8_t p = 1, q = 1;
        do {
            p = (uint8_t)(p ^ (uint8_t)(p << 1) ^ ((p & 0x80) ? 0x1B : 0));
            q ^= (uint8_t)(q << 1); q ^= (uint8_t)(q << 2); q ^= (uint8_t)(q << 4);
            if (q & 0x80) q ^= 0x09;
            uint8_t x = (uint8_t)(q ^ (uint8_t)((q << 1) | (q >> 7)) ^ (uint8_t)((q << 2) | (q >> 6)) ^
                                  (uint8_t)((q << 3) | (q >> 5)) ^ (uint8_t)((q << 4) | (q >> 4)));
            s[p] = (uint8_t)(x ^ 0x63);
        } while (p != 1);
        s[0] = 0x63;
    }
};
const SBox& sbox() { static const SBox sb; return sb; }

inline uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1B)); }

struct Aes256 {
    uint8_t rk[15][16];
    explicit Aes256(const uint8_t key[32]) {
        const uint8_t* S = sbox().s;
        uint8_t w[240];
        memcpy(w, key, 32);
        uint8_t rcon = 1;
        for (int i = 32; i < 240; i += 4) {
            uint8_t t[4] = {w[i - 4], w[i - 3], w[i - 2], w[i - 1]};
            if ((i % 32) == 0) {
                uint8_t t0 = t[0];
                t[0] = (uint8_t)(S[t[1]] ^ rcon); t[1] = S[t[2]]; t[2] = S[t[3]]; t[3] = S[t0];
                rcon = xtime(rcon);
            } else if ((i % 32) == 16) {
                for (int j = 0; j < 4; j++) t[j] = S[t[j]];
            }
            for (int j = 0; j < 4; j++) w[i + j] = (uint8_t)(w[i - 32 + j] ^ t[j]);
        }
        for (int r = 0; r < 15; r++) memcpy(rk[r], w + 16 * r, 16);
        secure_zero(w, sizeof(w));
    }
    ~Aes256() { secure_zero(rk, sizeof(rk)); }

    void encrypt(const uint8_t in[16], uint8_t out[16]) const {
        const uint8_t* S = sbox().s;
        uint8_t st[16];
        for (int i = 0; i < 16; i++) st[i] = in[i] ^ rk[0][i];
        for (int round = 1; round <= 14; round++) {
            uint8_t t[16];
            // SubBytes + ShiftRows (state is column-major: index = 4*col + row)
            for (int c = 0; c < 4; c++)
                for (int r = 0; r < 4; r++) t[4 * c + r] = S[st[4 * ((c + r) & 3) + r]];
            if (round != 14) {
                for (int c = 0; c < 4; c++) {
                    uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
                    uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                    st[4 * c]     = (uint8_t)(a0 ^ all ^ xtime((uint8_t)(a0 ^ a1)));
                    st[4 * c + 1] = (uint8_t)(a1 ^ all ^ xtime((uint8_t)(a1 ^ a2)));
                    st[4 * c + 2] = (uint8_t)(a2 ^ all ^ xtime((uint8_t)(a2 ^ a3)));
                    st[4 * c + 3] = (uint8_t)(a3 ^ all ^ xtime((uint8_t)(a3 ^ a0)));
                }
            } else {
                memcpy(st, t, 16);
            }
            for (int i = 0; i < 16; i++) st[i] ^= rk[round][i];
        }
        memcpy(out, st, 16);
        secure_zero(st, 16);
    }
};

// GF(2^128) multiply for GHASH, bit-serial and branch-free.
void gf_mul(uint8_t x[16], const uint8_t h[16]) {
    uint8_t z[16] = {0}, v[16];
    memcpy(v, h, 16);
    for (int i = 0; i < 128; i++) {
        uint8_t bit = (uint8_t)((x[i >> 3] >> (7 - (i & 7))) & 1);
        uint8_t m = (uint8_t)(0 - bit);
        for (int j = 0; j < 16; j++) z[j] ^= (uint8_t)(v[j] & m);
        uint8_t lsb = (uint8_t)(v[15] & 1);
        for (int j = 15; j > 0; j--) v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
        v[0] >>= 1;
        v[0] ^= (uint8_t)(0xE1 & (0 - lsb));
    }
    memcpy(x, z, 16);
}

struct Ghash {
    uint8_t y[16], h[16];
    explicit Ghash(const uint8_t hh[16]) { memset(y, 0, 16); memcpy(h, hh, 16); }
    void update_padded(const uint8_t* d, size_t len) {
        while (len) {
            size_t n = len < 16 ? len : 16;
            for (size_t i = 0; i < n; i++) y[i] ^= d[i];
            gf_mul(y, h);
            d += n; len -= n;
        }
    }
};

void inc32(uint8_t ctr[16]) {
    for (int i = 15; i >= 12; i--) if (++ctr[i] != 0) break;
}

void gcm_core(const Aes256& aes, const uint8_t iv[12], const uint8_t* aad, size_t aadlen,
              const uint8_t* ct_for_hash, size_t len, uint8_t tag[16]) {
    uint8_t zero[16] = {0}, h[16];
    aes.encrypt(zero, h);
    Ghash g(h);
    g.update_padded(aad, aadlen);
    g.update_padded(ct_for_hash, len);
    uint8_t lens[16];
    store64be(lens, (uint64_t)aadlen * 8);
    store64be(lens + 8, (uint64_t)len * 8);
    for (int i = 0; i < 16; i++) g.y[i] ^= lens[i];
    gf_mul(g.y, g.h);
    uint8_t j0[16], ek[16];
    memcpy(j0, iv, 12); j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    aes.encrypt(j0, ek);
    for (int i = 0; i < 16; i++) tag[i] = (uint8_t)(g.y[i] ^ ek[i]);
    secure_zero(h, 16); secure_zero(g.y, 16); secure_zero(g.h, 16);
}

void gctr(const Aes256& aes, const uint8_t iv[12], const uint8_t* in, uint8_t* out, size_t len) {
    uint8_t ctr[16], ks[16];
    memcpy(ctr, iv, 12); ctr[12] = 0; ctr[13] = 0; ctr[14] = 0; ctr[15] = 1;
    size_t off = 0;
    while (off < len) {
        inc32(ctr);
        aes.encrypt(ctr, ks);
        size_t n = len - off < 16 ? len - off : 16;
        for (size_t i = 0; i < n; i++) out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        off += n;
    }
    secure_zero(ks, 16);
}

}  // namespace

void aes256gcm_seal(const uint8_t key[32], const uint8_t iv[12], const uint8_t* aad, size_t aadlen,
                    const uint8_t* pt, size_t ptlen, uint8_t* ct, uint8_t tag[16]) {
    Aes256 aes(key);
    gctr(aes, iv, pt, ct, ptlen);
    gcm_core(aes, iv, aad, aadlen, ct, ptlen, tag);
}

bool aes256gcm_open(const uint8_t key[32], const uint8_t iv[12], const uint8_t* aad, size_t aadlen,
                    const uint8_t* ct, size_t ctlen, const uint8_t tag[16], uint8_t* pt) {
    Aes256 aes(key);
    uint8_t calc[16];
    gcm_core(aes, iv, aad, aadlen, ct, ctlen, calc);
    if (!ct_equal(calc, tag, 16)) return false;
    gctr(aes, iv, ct, pt, ctlen);
    return true;
}

}  // namespace stg
