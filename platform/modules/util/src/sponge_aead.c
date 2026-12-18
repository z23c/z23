/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * SHA3-256 sponge AEAD: counter encryption and encrypt-then-MAC implementation. */
#include "util/sponge_aead.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"

#include <stdbool.h>

static const uint8_t enc_domain[] = "z23-sponge-aead-v1/enc";
static const uint8_t mac_domain[] = "z23-sponge-aead-v1/mac";
static const uint8_t ks_domain[] = "z23-sponge-aead-v1/ks";
static const uint8_t tag_domain[] = "z23-sponge-aead-v1/tag";

/* Subtraction avoids overflowing an end-address calculation. */
static bool overlaps(const void *a, size_t an, const void *b, size_t bn)
{
    if (an == 0 || bn == 0) return false;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < an : x - y < bn;
}

static bool protected_overlap(const void *out, size_t n,
                              const uint8_t *key, const uint8_t *nonce,
                              const uint8_t *aad, size_t aad_len)
{
    return overlaps(out, n, key, 32) || overlaps(out, n, nonce, 24) ||
           overlaps(out, n, aad, aad_len);
}

static bool valid_pointers(const uint8_t *key, const uint8_t *nonce,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *in, size_t n, uint8_t *out,
                           const uint8_t *tag)
{
    if (!key || !nonce || !tag) return false;
    if (aad_len && !aad) return false;
    return n == 0 || (in && out);
}

static bool valid_buffers(const uint8_t *key, const uint8_t *nonce,
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *in, size_t n, uint8_t *out,
                          const uint8_t *tag)
{
    if (!valid_pointers(key, nonce, aad, aad_len, in, n, out, tag)) return false;
    if (in != out && overlaps(in, n, out, n)) return false;
    if (overlaps(tag, 32, in, n) || overlaps(tag, 32, out, n)) return false;
    return !protected_overlap(out, n, key, nonce, aad, aad_len);
}

static void finish(struct sha3_256_ctx *ctx, uint8_t out[32])
{
    sha3_256_finalize(ctx, out);
    memory_cleanse(ctx, sizeof(*ctx));
}

static void derive(const uint8_t *domain, size_t domain_len,
                   const uint8_t key[32], const uint8_t nonce[24], uint8_t out[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, domain, domain_len);
    sha3_256_write(&ctx, key, 32);
    sha3_256_write(&ctx, nonce, 24);
    finish(&ctx, out);
}

static void stream_block(const uint8_t enc[32], const uint8_t nonce[24],
                         uint64_t counter, uint8_t block[32])
{
    struct sha3_256_ctx ctx;
    uint8_t count[8];
    zcl_write_u64_le(count, counter);
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, ks_domain, sizeof(ks_domain));
    sha3_256_write(&ctx, enc, 32);
    sha3_256_write(&ctx, nonce, 24);
    sha3_256_write(&ctx, count, sizeof(count));
    finish(&ctx, block);
    memory_cleanse(count, sizeof(count));
}

static void crypt(const uint8_t key[32], const uint8_t nonce[24],
                  const uint8_t *in, size_t n, uint8_t *out)
{
    uint8_t enc[32], block[32];
    uint64_t counter = 0;
    derive(enc_domain, sizeof(enc_domain), key, nonce, enc);
    while (n) {
        size_t take = n < sizeof(block) ? n : sizeof(block);
        stream_block(enc, nonce, counter++, block);
        for (size_t i = 0; i < take; ++i) out[i] = in[i] ^ block[i];
        in += take;
        out += take;
        n -= take;
    }
    memory_cleanse(enc, sizeof(enc));
    memory_cleanse(block, sizeof(block));
}

static void hash_field(struct sha3_256_ctx *ctx, const uint8_t *data, size_t n)
{
    uint8_t size[8];
    zcl_write_u64_le(size, (uint64_t)n);
    sha3_256_write(ctx, size, sizeof(size));
    if (n) sha3_256_write(ctx, data, n);
    memory_cleanse(size, sizeof(size));
}

static void authenticate(const uint8_t key[32], const uint8_t nonce[24],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *ct, size_t n, uint8_t tag[32])
{
    struct sha3_256_ctx ctx;
    uint8_t mac[32];
    derive(mac_domain, sizeof(mac_domain), key, nonce, mac);
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, tag_domain, sizeof(tag_domain));
    sha3_256_write(&ctx, mac, sizeof(mac));
    sha3_256_write(&ctx, nonce, 24);
    hash_field(&ctx, aad, aad_len);
    hash_field(&ctx, ct, n);
    finish(&ctx, tag);
    memory_cleanse(mac, sizeof(mac));
}

zcl_sponge_aead_status_t zcl_sponge_aead_seal(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len,
    uint8_t *ct, uint8_t tag[32])
{
    if (!valid_buffers(key, nonce, aad, aad_len, pt, pt_len, ct, tag))
        return ZCL_SPONGE_AEAD_ERR_INVALID_ARG;
    if (protected_overlap(tag, 32, key, nonce, aad, aad_len))
        return ZCL_SPONGE_AEAD_ERR_INVALID_ARG;
    crypt(key, nonce, pt, pt_len, ct);
    authenticate(key, nonce, aad, aad_len, ct, pt_len, tag);
    return ZCL_SPONGE_AEAD_OK;
}

zcl_sponge_aead_status_t zcl_sponge_aead_open(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t ct_len,
    const uint8_t tag[32], uint8_t *pt)
{
    uint8_t expected[32];
    volatile uint8_t diff = 0;
    if (!valid_buffers(key, nonce, aad, aad_len, ct, ct_len, pt, tag))
        return ZCL_SPONGE_AEAD_ERR_INVALID_ARG;
    authenticate(key, nonce, aad, aad_len, ct, ct_len, expected);
    for (size_t i = 0; i < sizeof(expected); ++i) diff |= expected[i] ^ tag[i];
    memory_cleanse(expected, sizeof(expected));
    if (diff) {
        if (ct_len) memory_cleanse(pt, ct_len);
        return ZCL_SPONGE_AEAD_ERR_AUTH_FAILED;
    }
    crypt(key, nonce, ct, ct_len, pt);
    return ZCL_SPONGE_AEAD_OK;
}

zcl_sponge_aead_status_t zcl_sponge_aead_seal_combined(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!out_len) return ZCL_SPONGE_AEAD_ERR_INVALID_ARG;
    *out_len = 0;
    if (pt_len > SIZE_MAX - 32) return ZCL_SPONGE_AEAD_ERR_INVALID_ARG;
    if (out_cap < pt_len + 32) return ZCL_SPONGE_AEAD_ERR_BUFFER_TOO_SMALL;
    if (!out) return ZCL_SPONGE_AEAD_ERR_INVALID_ARG;
    zcl_sponge_aead_status_t result = zcl_sponge_aead_seal(
        key, nonce, aad, aad_len, pt, pt_len, out, out + pt_len);
    if (result == ZCL_SPONGE_AEAD_OK) *out_len = pt_len + 32;
    return result;
}

zcl_sponge_aead_status_t zcl_sponge_aead_open_combined(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t in_len,
    uint8_t *pt, size_t pt_cap, size_t *pt_len)
{
    if (!pt_len) return ZCL_SPONGE_AEAD_ERR_INVALID_ARG;
    *pt_len = 0;
    if (!in || in_len < 32) return ZCL_SPONGE_AEAD_ERR_INVALID_ARG;
    size_t n = in_len - 32;
    if (pt_cap < n) return ZCL_SPONGE_AEAD_ERR_BUFFER_TOO_SMALL;
    zcl_sponge_aead_status_t result = zcl_sponge_aead_open(
        key, nonce, aad, aad_len, in, n, in + n, pt);
    if (result == ZCL_SPONGE_AEAD_OK) *pt_len = n;
    return result;
}
