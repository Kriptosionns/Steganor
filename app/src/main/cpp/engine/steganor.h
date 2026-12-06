/*
 * Steganor engine - public C API.
 *
 * Pixel buffers are RGBA, 8 bits per channel, row stride in bytes. Only R, G and B are
 * touched; alpha is never modified (the app normalises covers to opaque).
 */
#ifndef STEGANOR_H
#define STEGANOR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    STG_OK = 0,
    STG_ERR_ARG = 1,        /* invalid argument / unsupported image */
    STG_ERR_TOO_LARGE = 2,  /* message exceeds the engine limit */
    STG_ERR_CAPACITY = 3,   /* image too small / too smooth for this message */
    STG_ERR_NOT_FOUND = 4,  /* wrong password or no Steganor payload in image */
    STG_ERR_AUTH = 5,       /* payload found but failed authentication (corrupted) */
    STG_ERR_CORRUPT = 6,    /* payload authenticated but could not be decompressed */
    STG_ERR_NOMEM = 7,
    STG_ERR_INTERNAL = 8
};

enum { STG_CIPHER_NONE = 0, STG_CIPHER_CHACHA20_POLY1305 = 1, STG_CIPHER_AES256_GCM = 2 };

#define STG_MAX_PLAINTEXT (512u * 1024u)
#define STG_MAX_PIXELS 16000000u

typedef struct {
    uint64_t eligible_samples;  /* textured colour samples usable for embedding */
    uint64_t max_bytes;         /* largest message (bytes) with the strongest cipher overhead */
    uint64_t recommended_bytes; /* largest message that still gets the highest stealth tier */
} stg_capacity_t;

typedef struct {
    int32_t k;                   /* matrix-embedding parameter chosen (higher = fewer changes) */
    int32_t compressed;          /* 1 if the message was deflated */
    uint64_t container_bytes;    /* bytes actually hidden (after compression + crypto overhead) */
    uint64_t samples_changed;    /* colour samples altered by +/-1 */
    uint64_t samples_pool;       /* samples that were candidates */
    double change_ratio;         /* changed / all colour samples */
    double psnr_db;              /* resulting PSNR versus the cover */
} stg_embed_stats_t;

int stg_capacity(const uint8_t* rgba, uint32_t w, uint32_t h, uint32_t stride, stg_capacity_t* out);

int stg_embed(uint8_t* rgba, uint32_t w, uint32_t h, uint32_t stride,
              const uint8_t* msg, size_t msg_len,
              const uint8_t* pw, size_t pw_len,
              int cipher, int compress, stg_embed_stats_t* stats);

/* On success *out is malloc'ed (release with stg_free). */
int stg_extract(const uint8_t* rgba, uint32_t w, uint32_t h, uint32_t stride,
                const uint8_t* pw, size_t pw_len, uint8_t** out, size_t* out_len);

void stg_free(void* p);
/* Known-answer tests for all primitives; 0 = pass. */
int stg_self_test(void);
const char* stg_version(void);

#ifdef __cplusplus
}
#endif
#endif
