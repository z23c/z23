/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: v1 domain-separated chunk sealing, opening and XOR recovery. */
#include "blobmerkle/zchk.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "platform/rng.h"
#include "sha3/sha3.h"
#include <string.h>

/* sizeof includes exactly one terminal NUL in each domain. */
static const uint8_t priv[] = "z23.zchk.priv.key.v1";
static const uint8_t pub[] = "z23.zchk.pub.key.v1";
static const uint8_t stream[] = "z23.zchk.stream.v1";
static const uint8_t mac[] = "z23.zchk.mac.v1";
static const uint8_t loc[] = "z23.zchk.loc.v1";

static size_t bucket(size_t len)
{
    if (len <= ZCHK_SMALL_BYTES - ZCHK_HEADER_BYTES) return ZCHK_SMALL_BYTES;
    return len <= ZCHK_MAX_PAYLOAD ? ZCHK_BULK_BYTES : 0;
}

static bool uniform(size_t bytes)
{
    return bytes == ZCHK_SMALL_BYTES || bytes == ZCHK_BULK_BYTES;
}

static bool equal32(const uint8_t *a, const uint8_t *b)
{
    volatile unsigned diff = 0;
    for (size_t i = 0; i < 32; ++i)
        diff = diff | (unsigned)(a[i] ^ b[i]);
    return diff == 0;
}

static void finish(struct sha3_256_ctx *ctx, uint8_t out[32])
{
    sha3_256_finalize(ctx, out);
    memory_cleanse(ctx, sizeof(*ctx));
}

static void derive(const struct zchk_cap *cap, const uint8_t *plain,
                   size_t len, uint8_t key[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    if (cap->mode == ZCHK_MODE_PRIVATE) {
        sha3_256_write(&ctx, priv, sizeof(priv));
        sha3_256_write(&ctx, cap->salt, 32);
    } else {
        sha3_256_write(&ctx, pub, sizeof(pub));
    }
    if (len) sha3_256_write(&ctx, plain, len);
    finish(&ctx, key);
}

static bool keystream(const struct zchk_cap *cap, uint8_t *out, size_t bytes)
{
    uint8_t seed[sizeof(stream) + 64];
    memcpy(seed, stream, sizeof(stream));
    memcpy(seed + sizeof(stream), cap->key, 32);
    memcpy(seed + sizeof(stream) + 32, cap->salt, 32);
    bool ok = zcl_shake256(seed, sizeof(seed), out, bytes);
    memory_cleanse(seed, sizeof(seed));
    return ok;
}

static void authenticate(const struct zchk_cap *cap, const uint8_t *cipher,
                         size_t bytes, uint8_t tag[32])
{
    uint8_t meta[] = {(uint8_t)cap->mode, bytes == ZCHK_BULK_BYTES};
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, mac, sizeof(mac));
    sha3_256_write(&ctx, cap->key, 32);
    sha3_256_write(&ctx, meta, sizeof(meta));
    sha3_256_write(&ctx, cipher, bytes);
    finish(&ctx, tag);
}

static void locator(const uint8_t *cipher, size_t bytes, const uint8_t tag[32],
                    uint8_t h[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, loc, sizeof(loc));
    sha3_256_write(&ctx, cipher, bytes);
    sha3_256_write(&ctx, tag, 32);
    finish(&ctx, h);
}

bool zchk_verify_stored(const uint8_t h[32], const uint8_t *cipher,
                        size_t bytes, const uint8_t tag[32])
{
    if (!h || !cipher || !tag || !uniform(bytes)) return false;
    uint8_t expected[32];
    locator(cipher, bytes, tag, expected);
    return equal32(expected, h);
}

static bool init_cap(const struct zchk_options *options, struct zchk_cap *cap)
{
    *cap = (struct zchk_cap){0};
    if (options) cap->mode = options->mode;
    if (cap->mode == ZCHK_MODE_PUBLIC_GAMING) return true;
    if (cap->mode != ZCHK_MODE_PRIVATE) return false;
    if (options && options->salt) memcpy(cap->salt, options->salt, 32);
    else if (!rng_host_fill(cap->salt, 32)) return false;
    return !equal32(cap->salt, (const uint8_t[32]){0});
}

size_t zchk_seal(const struct zchk_options *options,
                 const uint8_t *plain, size_t len,
                 uint8_t *cipher, size_t capacity,
                 uint8_t tag[32], struct zchk_cap *cap)
{
    size_t bytes = bucket(len);
    if (!cap || !tag || !cipher || (!plain && len) || !bytes || capacity < bytes)
        return 0;
    if (!init_cap(options, cap)) return 0;
    derive(cap, plain, len, cap->key);
    if (!keystream(cap, cipher, bytes)) {
        memory_cleanse(cap, sizeof(*cap));
        memory_cleanse(cipher, bytes);
        return 0;
    }
    /* XOR in place. Zero padding leaves the rest of the stream unchanged. */
    zcl_write_u32_le(cipher, zcl_read_u32_le(cipher) ^ (uint32_t)len);
    cipher[4] ^= (uint8_t)cap->mode;
    cipher[5] ^= (uint8_t)(bytes == ZCHK_BULK_BYTES);
    for (size_t i = 0; i < len; ++i)
        cipher[ZCHK_HEADER_BYTES + i] ^= plain[i];
    authenticate(cap, cipher, bytes, tag);
    locator(cipher, bytes, tag, cap->h);
    return bytes;
}

static bool valid_frame(const struct zchk_cap *cap, const uint8_t *frame,
                        size_t bytes, size_t len)
{
    if (bucket(len) != bytes || frame[4] != cap->mode ||
        frame[5] != (bytes == ZCHK_BULK_BYTES) || frame[6] || frame[7])
        return false;
    uint8_t diff = 0;
    for (size_t i = ZCHK_HEADER_BYTES + len; i < bytes; ++i)
        diff |= frame[i];
    if (diff) return false;

    /* The MAC omits salt. Bind the recovered plaintext to the capability. */
    uint8_t key[32];
    derive(cap, frame + ZCHK_HEADER_BYTES, len, key);
    bool ok = equal32(key, cap->key);
    memory_cleanse(key, sizeof(key));
    return ok;
}

static bool valid_tag(const struct zchk_cap *cap, const uint8_t *cipher,
                      size_t bytes, const uint8_t tag[32])
{
    if (!cap || !zchk_verify_stored(cap->h, cipher, bytes, tag)) return false;
    if (cap->mode != ZCHK_MODE_PRIVATE && cap->mode != ZCHK_MODE_PUBLIC_GAMING)
        return false;
    if (equal32(cap->salt, (const uint8_t[32]){0}) !=
        (cap->mode == ZCHK_MODE_PUBLIC_GAMING)) return false;
    uint8_t expected[32];
    authenticate(cap, cipher, bytes, expected);
    bool ok = equal32(expected, tag);
    memory_cleanse(expected, sizeof(expected));
    return ok;
}

bool zchk_open(const struct zchk_cap *cap, const uint8_t *cipher,
               size_t bytes, const uint8_t tag[32],
               uint8_t *plain, size_t capacity, size_t *len)
{
    if (len) *len = 0;
    if (plain) memory_cleanse(plain, capacity);
    if (!len || !plain || !valid_tag(cap, cipher, bytes, tag)) return false;

    uint8_t frame[ZCHK_BULK_BYTES];
    bool ok = keystream(cap, frame, bytes);
    if (ok) {
        for (size_t i = 0; i < bytes; ++i) frame[i] ^= cipher[i];
        size_t n = zcl_read_u32_le(frame);
        ok = n <= capacity && valid_frame(cap, frame, bytes, n);
        if (ok) {
            memcpy(plain, frame + ZCHK_HEADER_BYTES, n);
            *len = n;
        }
    }
    memory_cleanse(frame, bytes);
    return ok;
}

static bool parity_xor(const uint8_t *const chunks[], size_t count,
                       size_t bytes, const uint8_t *parity, uint8_t *out)
{
    if (!chunks || !out || !uniform(bytes) || !count ||
        count > BLOBMERKLE_MAX_CHUNKS) return false;
    size_t missing = 0;
    for (size_t i = 0; i < count; ++i) missing += chunks[i] == NULL;
    if (missing != (size_t)(parity != NULL)) return false;
    if (parity) memcpy(out, parity, bytes);
    else memset(out, 0, bytes);
    for (size_t i = 0; i < count; ++i) {
        if (!chunks[i]) continue;
        for (size_t j = 0; j < bytes; ++j) out[j] ^= chunks[i][j];
    }
    return true;
}

bool zchk_parity_build(const uint8_t *const chunks[], size_t count,
                       size_t bytes, uint8_t *parity)
{
    return parity_xor(chunks, count, bytes, NULL, parity);
}

bool zchk_parity_recover(const uint8_t *const chunks[], size_t count,
                         size_t bytes, const uint8_t *parity, uint8_t *out)
{
    return parity && parity_xor(chunks, count, bytes, parity, out);
}
