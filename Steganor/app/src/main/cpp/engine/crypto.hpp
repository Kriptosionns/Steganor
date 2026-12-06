// Steganor engine - cryptographic primitives (implemented from the RFCs / FIPS specs).
// SHA-256 (FIPS 180-4), HMAC (RFC 2104), HKDF-Expand (RFC 5869), scrypt (RFC 7914),
// ChaCha20-Poly1305 (RFC 8439), AES-256-GCM (NIST SP 800-38D).
#pragma once
#include "util.hpp"

namespace stg {

// ---- SHA-256 / HMAC / HKDF / scrypt ----------------------------------------
struct Sha256 {
    uint32_t h[8];
    uint8_t buf[64];
    uint64_t total;
    size_t fill;
    Sha256() { reset(); }
    void reset();
    void update(const uint8_t* data, size_t len);
    void final(uint8_t out[32]);
private:
    void block(const uint8_t* p);
};

void sha256(const uint8_t* data, size_t len, uint8_t out[32]);
void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen, uint8_t out[32]);
// HKDF-Expand with a 32-byte PRK. outlen <= 255*32.
void hkdf_expand(const uint8_t prk[32], const uint8_t* info, size_t infolen, uint8_t* out, size_t outlen);
void pbkdf2_hmac_sha256(const uint8_t* pw, size_t pwlen, const uint8_t* salt, size_t saltlen,
                        uint32_t iterations, uint8_t* out, size_t outlen);
// Memory-hard KDF. Returns false on invalid params or allocation failure.
bool scrypt(const uint8_t* pw, size_t pwlen, const uint8_t* salt, size_t saltlen,
            uint64_t N, uint32_t r, uint32_t p, uint8_t* out, size_t outlen);

// ---- ChaCha20 / Poly1305 ----------------------------------------------------
void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]);
void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                  const uint8_t* in, uint8_t* out, size_t len);

void poly1305_mac(const uint8_t key[32], const uint8_t* msg, size_t len, uint8_t tag[16]);

void chacha20poly1305_seal(const uint8_t key[32], const uint8_t nonce[12],
                           const uint8_t* aad, size_t aadlen,
                           const uint8_t* pt, size_t ptlen, uint8_t* ct, uint8_t tag[16]);
bool chacha20poly1305_open(const uint8_t key[32], const uint8_t nonce[12],
                           const uint8_t* aad, size_t aadlen,
                           const uint8_t* ct, size_t ctlen, const uint8_t tag[16], uint8_t* pt);

// Deterministic CSPRNG built on the ChaCha20 keystream (used for keyed shuffles,
// whitening and random +/-1 choices).
class ChaChaStream {
public:
    ChaChaStream(const uint8_t key[32], const uint8_t nonce[12]);
    ~ChaChaStream();
    uint32_t next32();
    // Uniform integer in [0, n) without modulo bias. n must be > 0.
    uint32_t uniform(uint32_t n);
    int bit();
    void fill(uint8_t* out, size_t len);
private:
    uint8_t key_[32];
    uint8_t nonce_[12];
    uint32_t counter_;
    uint8_t buf_[64];
    size_t pos_;
    uint32_t bitbuf_;
    int bitcnt_;
    void refill();
};

// ---- AES-256-GCM (96-bit IV, 128-bit tag) -----------------------------------
void aes256gcm_seal(const uint8_t key[32], const uint8_t iv[12],
                    const uint8_t* aad, size_t aadlen,
                    const uint8_t* pt, size_t ptlen, uint8_t* ct, uint8_t tag[16]);
bool aes256gcm_open(const uint8_t key[32], const uint8_t iv[12],
                    const uint8_t* aad, size_t aadlen,
                    const uint8_t* ct, size_t ctlen, const uint8_t tag[16], uint8_t* pt);

}  // namespace stg
