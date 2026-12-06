/*
 * Steganor core: "Stable Adaptive Matrix Embedding".
 *
 * Goals: make the hidden payload statistically hard to notice.
 *   1. Stable texture map  - costs are computed only from the 6 high bits of every sample. Embedding
 *      never crosses a 4-level boundary, so the decoder rebuilds exactly the same map from the stego image.
 *   2. Texture-first       - samples are ranked by local texture; smooth areas (where changes show) are never used.
 *   3. Matrix embedding    - Hamming-code syndrome coding changes at most 1 sample per group of (2^k - 1),
 *      embedding k bits. k is picked per message to minimise expected distortion.
 *   4. LSB matching (+/-1) - never plain LSB replacement.
 *   5. Keyed scatter       - group membership is a ChaCha20-keyed shuffle derived with scrypt from the password
 *      and an image-bound salt.
 *   6. Whitened container  - everything embedded (header + body) is XOR-whitened with a keystream and the body
 *      is optionally AEAD encrypted, so the embedded bits are indistinguishable from random.
 */
#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <new>
#include <queue>
#include <zlib.h>

#include "crypto.hpp"
#include "steganor.h"

namespace stg {
namespace {

constexpr int TMIN = 6;                 // minimum texture cost for an eligible sample
constexpr int HDR_BITS = 64;
constexpr int KMAX = 10;
constexpr size_t MAX_CONTAINER = (size_t)STG_MAX_PLAINTEXT + 64;
constexpr uint64_t SCRYPT_N = 1u << 15;  // 32 MiB
constexpr uint32_t SCRYPT_R = 8;
constexpr uint32_t SCRYPT_P = 1;

const uint8_t NONCE_HDR[12] = {'S', 'T', 'G', '-', 'H', 'D', 'R', '-', '0', '0', '0', '1'};
const uint8_t NONCE_BODY[12] = {'S', 'T', 'G', '-', 'B', 'O', 'D', 'Y', '0', '0', '0', '1'};
const uint8_t NONCE_SHUF[12] = {'S', 'T', 'G', '-', 'S', 'H', 'U', 'F', '0', '0', '0', '1'};

inline uint64_t mix64(uint64_t seed, uint64_t e) {
    uint64_t z = seed + (e + 1) * 0x9E3779B97F4A7C15ull;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

// Texture cost of colour sample (x,y,c): sum |delta| to the 8 neighbours on the 6 high bits.
inline int texture_cost(const uint8_t* px, size_t stride, uint32_t x, uint32_t y, int c) {
    const uint8_t* p = px + (size_t)y * stride + (size_t)x * 4 + c;
    const int v = p[0] >> 2;
    const uint8_t* up = p - stride;
    const uint8_t* dn = p + stride;
    int s = 0;
    s += std::abs((up[-4] >> 2) - v); s += std::abs((up[0] >> 2) - v); s += std::abs((up[4] >> 2) - v);
    s += std::abs((p[-4] >> 2) - v);                                     s += std::abs((p[4] >> 2) - v);
    s += std::abs((dn[-4] >> 2) - v); s += std::abs((dn[0] >> 2) - v); s += std::abs((dn[4] >> 2) - v);
    return s > 255 ? 255 : s;
}

inline uint8_t* elem_ptr(uint8_t* px, uint32_t w, size_t stride, uint32_t e) {
    uint32_t pix = e / 3, c = e - pix * 3;
    uint32_t y = pix / w, x = pix - y * w;
    return px + (size_t)y * stride + (size_t)x * 4 + c;
}

// LSB matching that never leaves the 4-level group (high 6 bits stay intact).
inline void set_lsb(uint8_t* p, int bit, ChaChaStream& rng) {
    uint8_t s = *p;
    if ((s & 1) == bit) return;
    uint8_t l2 = s & 3;
    if (l2 == 0) s = (uint8_t)(s + 1);
    else if (l2 == 3) s = (uint8_t)(s - 1);
    else s = (uint8_t)(rng.bit() ? s + 1 : s - 1);
    *p = s;
}

struct HdrCand { uint64_t hash; uint32_t e; uint8_t cost; };
struct HdrLess { bool operator()(const HdrCand& a, const HdrCand& b) const { return a.hash < b.hash; } };

struct Analysis {
    uint8_t imgsalt[32];
    uint64_t seed_img = 0;
    uint64_t hist[256];
    uint64_t total = 0;                 // eligible samples excluding header samples
    uint32_t hdr_elem[HDR_BITS];        // header samples ordered by hash
    uint64_t hdr_thr = 0;
    bool have_header = false;
};

int analyze(const uint8_t* px, uint32_t w, uint32_t h, size_t stride, bool need_header, Analysis& A) {
    // 1) image-bound salt: digest of every sample's 6 high bits (unchanged by embedding).
    Sha256 sh;
    static const char dom[] = "steganor/img/v1";
    sh.update(reinterpret_cast<const uint8_t*>(dom), sizeof(dom) - 1);
    uint8_t dim[8];
    store32be(dim, w); store32be(dim + 4, h);
    sh.update(dim, 8);
    Bytes row((size_t)w * 3);
    for (uint32_t y = 0; y < h; y++) {
        const uint8_t* r = px + (size_t)y * stride;
        for (uint32_t x = 0; x < w; x++) {
            row[3 * x] = r[4 * x] & 0xFC; row[3 * x + 1] = r[4 * x + 1] & 0xFC; row[3 * x + 2] = r[4 * x + 2] & 0xFC;
        }
        sh.update(row.data(), row.size());
    }
    sh.final(A.imgsalt);
    A.seed_img = load64le(A.imgsalt + 24);

    // 2) texture histogram (+ header sample selection).
    memset(A.hist, 0, sizeof(A.hist));
    std::priority_queue<HdrCand, std::vector<HdrCand>, HdrLess> heap;
    uint64_t cur_max = ~0ull;
    for (uint32_t y = 1; y + 1 < h; y++) {
        for (uint32_t x = 1; x + 1 < w; x++) {
            for (int c = 0; c < 3; c++) {
                int cost = texture_cost(px, stride, x, y, c);
                if (cost < TMIN) continue;
                A.hist[cost]++;
                if (need_header) {
                    uint32_t e = ((uint32_t)y * w + x) * 3 + c;
                    uint64_t hh = mix64(A.seed_img, e);
                    if (heap.size() < (size_t)HDR_BITS) {
                        heap.push({hh, e, (uint8_t)cost});
                        if (heap.size() == (size_t)HDR_BITS) cur_max = heap.top().hash;
                    } else if (hh < cur_max) {
                        heap.pop();
                        heap.push({hh, e, (uint8_t)cost});
                        cur_max = heap.top().hash;
                    }
                }
            }
        }
    }
    if (need_header) {
        if (heap.size() < (size_t)HDR_BITS) return STG_ERR_CAPACITY;
        std::vector<HdrCand> hc;
        while (!heap.empty()) { hc.push_back(heap.top()); heap.pop(); }
        std::sort(hc.begin(), hc.end(), HdrLess());
        for (int i = 0; i < HDR_BITS; i++) { A.hdr_elem[i] = hc[i].e; A.hist[hc[i].cost]--; }
        A.hdr_thr = hc.back().hash;
        A.have_header = true;
    }
    A.total = 0;
    for (int c = TMIN; c < 256; c++) A.total += A.hist[c];
    return STG_OK;
}

struct Cutoff { int cstar = 0; uint64_t thr = 0; };

bool make_cutoff(const uint64_t hist[256], uint64_t M, Cutoff& co) {
    if (M == 0) return false;
    uint64_t acc = 0;
    for (int c = 255; c >= TMIN; --c) {
        if (acc + hist[c] >= M) {
            uint64_t need = M - acc;
            uint64_t take = need + need / 16 + 32;
            co.cstar = c;
            if (take >= hist[c]) co.thr = 1ull << 32;
            else co.thr = ((take << 32) + hist[c] - 1) / hist[c];
            return true;
        }
        acc += hist[c];
    }
    return false;
}

// Choose the matrix-embedding parameter with the lowest expected distortion.
int choose_k(const uint64_t hist[256], uint64_t total, uint64_t L_bits) {
    double best = 1e300;
    int bk = 0;
    for (int k = 1; k <= KMAX; k++) {
        uint64_t groups = (L_bits + k - 1) / k;
        uint64_t M = groups * ((1ull << k) - 1);
        if (M > total) continue;
        double sum = 0; uint64_t acc = 0;
        for (int c = 255; c >= TMIN && acc < M; --c) {
            uint64_t t = std::min<uint64_t>(hist[c], M - acc);
            sum += (double)t / (1.0 + c);
            acc += t;
        }
        double dist = (double)groups * (1.0 - 1.0 / (double)(1u << k)) * (sum / (double)M);
        if (dist <= best) { best = dist; bk = k; }
    }
    return bk;
}

bool collect_pool(const uint8_t* px, uint32_t w, uint32_t h, size_t stride, const Analysis& A,
                  const Cutoff& co, uint64_t pool_seed, uint64_t reserve, std::vector<uint32_t>& pool) {
    try { pool.reserve((size_t)(reserve + reserve / 16 + 64)); } catch (...) { return false; }
    try {
        for (uint32_t y = 1; y + 1 < h; y++) {
            for (uint32_t x = 1; x + 1 < w; x++) {
                for (int c = 0; c < 3; c++) {
                    int cost = texture_cost(px, stride, x, y, c);
                    if (cost < TMIN || cost < co.cstar) continue;
                    uint32_t e = ((uint32_t)y * w + x) * 3 + c;
                    if (cost == co.cstar && (mix64(pool_seed, e) >> 32) >= co.thr) continue;
                    if (mix64(A.seed_img, e) <= A.hdr_thr) continue;  // reserved for the header
                    pool.push_back(e);
                }
            }
        }
    } catch (...) { return false; }
    return true;
}

struct Keys {
    Secret<32> master, wh, mac, shuf;
    uint64_t pool_seed = 0;
};

bool derive_keys(const uint8_t* pw, size_t pwlen, const uint8_t imgsalt[32], Keys& K) {
    if (!scrypt(pw, pwlen, imgsalt, 32, SCRYPT_N, SCRYPT_R, SCRYPT_P, K.master.v, 32)) return false;
    static const char l_wh[] = "steganor/v1/whiten", l_mac[] = "steganor/v1/mac",
                      l_shuf[] = "steganor/v1/shuffle", l_pool[] = "steganor/v1/select";
    hkdf_expand(K.master.v, (const uint8_t*)l_wh, sizeof(l_wh) - 1, K.wh.v, 32);
    hkdf_expand(K.master.v, (const uint8_t*)l_mac, sizeof(l_mac) - 1, K.mac.v, 32);
    hkdf_expand(K.master.v, (const uint8_t*)l_shuf, sizeof(l_shuf) - 1, K.shuf.v, 32);
    uint8_t t[8];
    hkdf_expand(K.master.v, (const uint8_t*)l_pool, sizeof(l_pool) - 1, t, 8);
    K.pool_seed = load64le(t);
    secure_zero(t, 8);
    return true;
}

void whiten(const Keys& K, const uint8_t nonce[12], uint8_t* data, size_t len) {
    ChaChaStream s(K.wh.v, nonce);
    uint8_t ks[256];
    size_t off = 0;
    while (off < len) {
        size_t n = std::min(len - off, sizeof(ks));
        s.fill(ks, n);
        for (size_t i = 0; i < n; i++) data[off + i] ^= ks[i];
        off += n;
    }
    secure_zero(ks, sizeof(ks));
}

void header_mac3(const Keys& K, const uint8_t hdr5[5], uint8_t out[3]) {
    uint8_t m[8] = {'h', 'd', 'r', hdr5[0], hdr5[1], hdr5[2], hdr5[3], hdr5[4]};
    uint8_t t[32];
    hmac_sha256(K.mac.v, 32, m, sizeof(m), t);
    memcpy(out, t, 3);
}

void none_mac4(const Keys& K, const uint8_t hdr5[5], const uint8_t* plain, size_t n, uint8_t out[4]) {
    Bytes m;
    m.reserve(n + 9);
    const char tag[] = "none";
    m.insert(m.end(), tag, tag + 4);
    m.insert(m.end(), hdr5, hdr5 + 5);
    m.insert(m.end(), plain, plain + n);
    uint8_t t[32];
    hmac_sha256(K.mac.v, 32, m.data(), m.size(), t);
    memcpy(out, t, 4);
    secure_zero(m.data(), m.size());
}

void enc_key_nonce(const Keys& K, int cipher, const uint8_t salt[16], uint8_t key[32], uint8_t nonce[12]) {
    uint8_t info[16 + 17];
    memcpy(info, "steganor/v1/enc/", 16);
    info[16] = (uint8_t)('0' + cipher);
    memcpy(info + 17, salt, 16);
    uint8_t okm[44];
    hkdf_expand(K.master.v, info, sizeof(info), okm, 44);
    memcpy(key, okm, 32); memcpy(nonce, okm + 32, 12);
    secure_zero(okm, sizeof(okm));
}

bool deflate_raw(const uint8_t* in, size_t n, Bytes& out) {
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (deflateInit2(&zs, 9, Z_DEFLATED, -15, 9, Z_DEFAULT_STRATEGY) != Z_OK) return false;
    out.resize(deflateBound(&zs, (uLong)n));
    zs.next_in = const_cast<Bytef*>(in); zs.avail_in = (uInt)n;
    zs.next_out = out.data(); zs.avail_out = (uInt)out.size();
    int r = deflate(&zs, Z_FINISH);
    size_t used = zs.total_out;
    deflateEnd(&zs);
    if (r != Z_STREAM_END) return false;
    out.resize(used);
    return true;
}

bool inflate_raw(const uint8_t* in, size_t n, size_t max_out, Bytes& out) {
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (inflateInit2(&zs, -15) != Z_OK) return false;
    out.resize(max_out);
    zs.next_in = const_cast<Bytef*>(in); zs.avail_in = (uInt)n;
    zs.next_out = out.data(); zs.avail_out = (uInt)max_out;
    int r = inflate(&zs, Z_FINISH);
    size_t used = zs.total_out;
    inflateEnd(&zs);
    if (r != Z_STREAM_END) return false;
    out.resize(used);
    return true;
}

inline int bit_at(const Bytes& b, uint64_t i) { return (b[(size_t)(i >> 3)] >> (7 - (i & 7))) & 1; }

}  // namespace
}  // namespace stg

// =============================================================== public API
using namespace stg;

extern "C" {

int stg_capacity(const uint8_t* rgba, uint32_t w, uint32_t h, uint32_t stride, stg_capacity_t* out) {
    if (!rgba || !out || w < 8 || h < 8 || stride < w * 4 || (uint64_t)w * h > STG_MAX_PIXELS) return STG_ERR_ARG;
    try {
        Analysis A;
        int rc = analyze(rgba, w, h, stride, false, A);
        if (rc != STG_OK) return rc;
        out->eligible_samples = A.total;
        uint64_t k1_bytes = A.total >= HDR_BITS ? (A.total - HDR_BITS) / 8 : 0;
        uint64_t maxb = k1_bytes > 32 ? k1_bytes - 32 : 0;
        uint64_t groups5 = A.total / 31;
        uint64_t rec_container = groups5 * 5 / 8;
        uint64_t recb = rec_container > 32 ? rec_container - 32 : 0;
        out->max_bytes = std::min<uint64_t>(maxb, STG_MAX_PLAINTEXT);
        out->recommended_bytes = std::min<uint64_t>(recb, out->max_bytes);
        return STG_OK;
    } catch (const std::bad_alloc&) { return STG_ERR_NOMEM; } catch (...) { return STG_ERR_INTERNAL; }
}

int stg_embed(uint8_t* rgba, uint32_t w, uint32_t h, uint32_t stride, const uint8_t* msg, size_t msg_len,
              const uint8_t* pw, size_t pw_len, int cipher, int compress, stg_embed_stats_t* stats) {
    if (!rgba || !msg || !pw || w < 8 || h < 8 || stride < w * 4 || (uint64_t)w * h > STG_MAX_PIXELS) return STG_ERR_ARG;
    if (pw_len == 0 || msg_len == 0 || cipher < 0 || cipher > 2) return STG_ERR_ARG;
    if (msg_len > STG_MAX_PLAINTEXT) return STG_ERR_TOO_LARGE;
    try {
        Analysis A;
        int rc = analyze(rgba, w, h, stride, true, A);
        if (rc != STG_OK) return rc;

        // Plaintext (optionally deflated).
        SecretBytes plain;
        bool compressed = false;
        if (compress) {
            Bytes z;
            if (deflate_raw(msg, msg_len, z) && z.size() < msg_len) { plain.b = z; compressed = true; secure_zero(z.data(), z.size()); }
        }
        if (!compressed) plain.b.assign(msg, msg + msg_len);

        const size_t plen = plain.b.size();
        const size_t clen = cipher == STG_CIPHER_NONE ? plen + 4 : 16 + plen + 16;
        if (clen > MAX_CONTAINER) return STG_ERR_TOO_LARGE;
        const uint64_t L = (uint64_t)clen * 8;
        const int k = choose_k(A.hist, A.total, L);
        if (k == 0) return STG_ERR_CAPACITY;
        const uint64_t groups = (L + k - 1) / k;
        const uint64_t n = (1ull << k) - 1;
        const uint64_t M = groups * n;

        Cutoff co;
        if (!make_cutoff(A.hist, M, co)) return STG_ERR_CAPACITY;
        std::vector<uint32_t> pool;

        Keys K;
        if (!derive_keys(pw, pw_len, A.imgsalt, K)) return STG_ERR_NOMEM;
        if (!collect_pool(rgba, w, h, stride, A, co, K.pool_seed, M, pool)) return STG_ERR_NOMEM;
        if (pool.size() < M) return STG_ERR_CAPACITY;

        // Header: [cipher:2 | compressed:1 | 0:1 | k:4] [container length u32 BE] -> + 3-byte keyed MAC.
        uint8_t hdr5[5];
        hdr5[0] = (uint8_t)((cipher << 6) | (compressed ? 0x20 : 0) | (k & 0x0F));
        store32be(hdr5 + 1, (uint32_t)clen);

        // Container.
        SecretBytes cont;
        cont.b.resize(clen);
        if (cipher == STG_CIPHER_NONE) {
            memcpy(cont.b.data(), plain.b.data(), plen);
            none_mac4(K, hdr5, plain.b.data(), plen, cont.b.data() + plen);
        } else {
            uint8_t salt[16];
            if (!random_bytes(salt, 16)) return STG_ERR_INTERNAL;
            Secret<32> ek; uint8_t nonce[12];
            enc_key_nonce(K, cipher, salt, ek.v, nonce);
            memcpy(cont.b.data(), salt, 16);
            uint8_t* ct = cont.b.data() + 16;
            uint8_t* tag = ct + plen;
            if (cipher == STG_CIPHER_CHACHA20_POLY1305) chacha20poly1305_seal(ek.v, nonce, hdr5, 5, plain.b.data(), plen, ct, tag);
            else aes256gcm_seal(ek.v, nonce, hdr5, 5, plain.b.data(), plen, ct, tag);
        }
        whiten(K, NONCE_BODY, cont.b.data(), clen);

        uint8_t hdr[8];
        memcpy(hdr, hdr5, 5);
        header_mac3(K, hdr5, hdr + 5);
        whiten(K, NONCE_HDR, hdr, 8);

        // Keyed partial shuffle of the pool.
        {
            ChaChaStream rs(K.shuf.v, NONCE_SHUF);
            const uint64_t P = pool.size();
            for (uint64_t i = 0; i < M; i++) {
                uint64_t j = i + rs.uniform((uint32_t)(P - i));
                std::swap(pool[(size_t)i], pool[(size_t)j]);
            }
        }

        // ---- nothing above modified the image; everything below does ----
        uint8_t rnd[32], rn[12] = {0};
        if (!random_bytes(rnd, 32) || !random_bytes(rn, 12)) return STG_ERR_INTERNAL;
        ChaChaStream flip(rnd, rn);
        uint64_t changed = 0;
        auto put = [&](uint32_t e, int bit) {
            uint8_t* p = elem_ptr(rgba, w, stride, e);
            uint8_t before = *p;
            set_lsb(p, bit, flip);
            if (*p != before) changed++;
        };
        for (int i = 0; i < HDR_BITS; i++) put(A.hdr_elem[i], (hdr[i >> 3] >> (7 - (i & 7))) & 1);

        for (uint64_t g = 0; g < groups; g++) {
            const uint32_t* ge = &pool[(size_t)(g * n)];
            uint32_t syn = 0;
            for (uint32_t j = 1; j <= n; j++)
                if (*elem_ptr(rgba, w, stride, ge[j - 1]) & 1) syn ^= j;
            uint32_t chunk = 0;
            for (int b = 0; b < k; b++) {
                uint64_t idx = g * (uint64_t)k + b;
                chunk = (chunk << 1) | (idx < L ? (uint32_t)bit_at(cont.b, idx) : 0u);
            }
            uint32_t d = syn ^ chunk;
            if (d) {
                uint8_t* p = elem_ptr(rgba, w, stride, ge[d - 1]);
                put(ge[d - 1], (*p & 1) ^ 1);
            }
        }
        secure_zero(rnd, 32);

        if (stats) {
            stats->k = k;
            stats->compressed = compressed ? 1 : 0;
            stats->container_bytes = clen;
            stats->samples_changed = changed;
            stats->samples_pool = pool.size();
            const double total = (double)w * h * 3.0;
            stats->change_ratio = (double)changed / total;
            stats->psnr_db = changed ? 10.0 * std::log10(255.0 * 255.0 * total / (double)changed) : 99.0;
        }
        return STG_OK;
    } catch (const std::bad_alloc&) { return STG_ERR_NOMEM; } catch (...) { return STG_ERR_INTERNAL; }
}

int stg_extract(const uint8_t* rgba, uint32_t w, uint32_t h, uint32_t stride, const uint8_t* pw, size_t pw_len,
                uint8_t** out, size_t* out_len) {
    if (!rgba || !pw || !out || !out_len || w < 8 || h < 8 || stride < w * 4 || (uint64_t)w * h > STG_MAX_PIXELS || pw_len == 0)
        return STG_ERR_ARG;
    *out = nullptr; *out_len = 0;
    try {
        Analysis A;
        int rc = analyze(rgba, w, h, stride, true, A);
        if (rc == STG_ERR_CAPACITY) return STG_ERR_NOT_FOUND;
        if (rc != STG_OK) return rc;
        Keys K;
        if (!derive_keys(pw, pw_len, A.imgsalt, K)) return STG_ERR_NOMEM;

        // Header.
        uint8_t hdr[8] = {0};
        for (int i = 0; i < HDR_BITS; i++) {
            const uint8_t* p = elem_ptr(const_cast<uint8_t*>(rgba), w, stride, A.hdr_elem[i]);
            hdr[i >> 3] |= (uint8_t)((*p & 1) << (7 - (i & 7)));
        }
        whiten(K, NONCE_HDR, hdr, 8);
        uint8_t mac[3];
        header_mac3(K, hdr, mac);
        if (!ct_equal(mac, hdr + 5, 3)) return STG_ERR_NOT_FOUND;
        const int cipher = hdr[0] >> 6;
        const bool compressed = (hdr[0] & 0x20) != 0;
        const int k = hdr[0] & 0x0F;
        const uint32_t clen = load32be(hdr + 1);
        if (cipher > 2 || (hdr[0] & 0x10) || k < 1 || k > KMAX) return STG_ERR_NOT_FOUND;
        const size_t min_clen = cipher == STG_CIPHER_NONE ? 5 : 33;
        if (clen < min_clen || clen > MAX_CONTAINER) return STG_ERR_NOT_FOUND;

        const uint64_t L = (uint64_t)clen * 8;
        const uint64_t groups = (L + k - 1) / k;
        const uint64_t n = (1ull << k) - 1;
        const uint64_t M = groups * n;
        Cutoff co;
        if (!make_cutoff(A.hist, M, co)) return STG_ERR_NOT_FOUND;
        std::vector<uint32_t> pool;
        if (!collect_pool(rgba, w, h, stride, A, co, K.pool_seed, M, pool)) return STG_ERR_NOMEM;
        if (pool.size() < M) return STG_ERR_NOT_FOUND;
        {
            ChaChaStream rs(K.shuf.v, NONCE_SHUF);
            const uint64_t P = pool.size();
            for (uint64_t i = 0; i < M; i++) {
                uint64_t j = i + rs.uniform((uint32_t)(P - i));
                std::swap(pool[(size_t)i], pool[(size_t)j]);
            }
        }

        SecretBytes cont;
        cont.b.assign(clen, 0);
        for (uint64_t g = 0; g < groups; g++) {
            const uint32_t* ge = &pool[(size_t)(g * n)];
            uint32_t syn = 0;
            for (uint32_t j = 1; j <= n; j++)
                if (*elem_ptr(const_cast<uint8_t*>(rgba), w, stride, ge[j - 1]) & 1) syn ^= j;
            for (int b = 0; b < k; b++) {
                uint64_t idx = g * (uint64_t)k + b;
                if (idx >= L) break;
                if ((syn >> (k - 1 - b)) & 1) cont.b[(size_t)(idx >> 3)] |= (uint8_t)(1 << (7 - (idx & 7)));
            }
        }
        whiten(K, NONCE_BODY, cont.b.data(), clen);

        SecretBytes plain;
        if (cipher == STG_CIPHER_NONE) {
            const size_t plen = clen - 4;
            uint8_t mac4[4];
            none_mac4(K, hdr, cont.b.data(), plen, mac4);
            if (!ct_equal(mac4, cont.b.data() + plen, 4)) return STG_ERR_AUTH;
            plain.b.assign(cont.b.begin(), cont.b.begin() + plen);
        } else {
            const size_t plen = clen - 32;
            Secret<32> ek; uint8_t nonce[12];
            enc_key_nonce(K, cipher, cont.b.data(), ek.v, nonce);
            const uint8_t* ct = cont.b.data() + 16;
            const uint8_t* tag = ct + plen;
            plain.b.resize(plen);
            bool ok = cipher == STG_CIPHER_CHACHA20_POLY1305
                          ? chacha20poly1305_open(ek.v, nonce, hdr, 5, ct, plen, tag, plain.b.data())
                          : aes256gcm_open(ek.v, nonce, hdr, 5, ct, plen, tag, plain.b.data());
            if (!ok) return STG_ERR_AUTH;
        }
        if (compressed) {
            SecretBytes raw;
            if (!inflate_raw(plain.b.data(), plain.b.size(), STG_MAX_PLAINTEXT, raw.b)) return STG_ERR_CORRUPT;
            plain.b.swap(raw.b);
        }
        if (plain.b.empty()) return STG_ERR_CORRUPT;
        uint8_t* res = static_cast<uint8_t*>(malloc(plain.b.size()));
        if (!res) return STG_ERR_NOMEM;
        memcpy(res, plain.b.data(), plain.b.size());
        *out = res;
        *out_len = plain.b.size();
        return STG_OK;
    } catch (const std::bad_alloc&) { return STG_ERR_NOMEM; } catch (...) { return STG_ERR_INTERNAL; }
}

void stg_free(void* p) { free(p); }
const char* stg_version(void) { return "Steganor engine 1.0 (SAME-1)"; }

}  // extern "C"
