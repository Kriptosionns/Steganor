// Test-only C wrappers so Python (ctypes) can cross-check every primitive against OpenSSL / hashlib.
#include "../app/src/main/cpp/engine/crypto.hpp"
using namespace stg;
extern "C" {
void t_sha256(const uint8_t* d, size_t n, uint8_t* out) { sha256(d, n, out); }
void t_hmac(const uint8_t* k, size_t kn, const uint8_t* m, size_t mn, uint8_t* out) { hmac_sha256(k, kn, m, mn, out); }
void t_hkdf_expand(const uint8_t* prk, const uint8_t* info, size_t il, uint8_t* out, size_t ol) { hkdf_expand(prk, info, il, out, ol); }
int t_scrypt(const uint8_t* pw, size_t pl, const uint8_t* s, size_t sl, uint64_t N, uint32_t r, uint32_t p, uint8_t* out, size_t ol) {
    return scrypt(pw, pl, s, sl, N, r, p, out, ol) ? 1 : 0;
}
void t_cc_seal(const uint8_t* k, const uint8_t* n, const uint8_t* aad, size_t al, const uint8_t* pt, size_t pl, uint8_t* ct, uint8_t* tag) {
    chacha20poly1305_seal(k, n, aad, al, pt, pl, ct, tag);
}
int t_cc_open(const uint8_t* k, const uint8_t* n, const uint8_t* aad, size_t al, const uint8_t* ct, size_t cl, const uint8_t* tag, uint8_t* pt) {
    return chacha20poly1305_open(k, n, aad, al, ct, cl, tag, pt) ? 1 : 0;
}
void t_gcm_seal(const uint8_t* k, const uint8_t* n, const uint8_t* aad, size_t al, const uint8_t* pt, size_t pl, uint8_t* ct, uint8_t* tag) {
    aes256gcm_seal(k, n, aad, al, pt, pl, ct, tag);
}
int t_gcm_open(const uint8_t* k, const uint8_t* n, const uint8_t* aad, size_t al, const uint8_t* ct, size_t cl, const uint8_t* tag, uint8_t* pt) {
    return aes256gcm_open(k, n, aad, al, ct, cl, tag, pt) ? 1 : 0;
}
void t_chacha_block(const uint8_t* k, uint32_t ctr, const uint8_t* n, uint8_t* out) { chacha20_block(k, ctr, n, out); }
void t_poly1305(const uint8_t* k, const uint8_t* m, size_t n, uint8_t* tag) { poly1305_mac(k, m, n, tag); }
}
