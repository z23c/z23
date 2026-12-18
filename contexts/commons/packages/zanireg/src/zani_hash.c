/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Digest primitives: FNV-1a-64 and SHA3-256 (Keccak-f[1600], rate 136). */
#include "zanireg_internal.h"

static const unsigned char zanir_rotation[25] = {
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39,
    41, 45, 15, 21, 8, 18, 2, 61, 56, 14
};

static const uint64_t zanir_round_constant[24] = {
    UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
    UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
    UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
    UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
    UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
    UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
    UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
    UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
    UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
    UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)
};

uint64_t zanireg_fnv1a64(const void *data, size_t len)
{
    if (len && !data)
        return 0;
    const uint8_t *p = data;
    uint64_t hash = UINT64_C(0xcbf29ce484222325);
    for (size_t i = 0; i < len; ++i) {
        hash ^= p[i];
        hash *= UINT64_C(0x100000001b3);
    }
    return hash;
}

void zanireg_hash_fnv(struct zanireg_hash *out, uint64_t value)
{
    memset(out, 0, sizeof *out);
    out->kind = ZANIREG_HASH_FNV1A64;
    for (unsigned i = 0; i < 8; ++i)
        out->bytes[i] = (uint8_t)(value >> (8 * (7 - i)));
}

void zanireg_hash_sha3(struct zanireg_hash *out, const uint8_t digest[ZANIREG_HASH_BYTES])
{
    memset(out, 0, sizeof *out);
    out->kind = ZANIREG_HASH_SHA3_256;
    memcpy(out->bytes, digest, ZANIREG_HASH_BYTES);
}

bool zanireg_hash_of(struct zanireg_hash *out, enum zanireg_hash_kind kind,
                     const void *data, size_t len)
{
    if (!out)
        return false;
    if (kind == ZANIREG_HASH_FNV1A64 && (data || len == 0)) {
        zanireg_hash_fnv(out, zanireg_fnv1a64(data, len));
        return true;
    }
    if (kind != ZANIREG_HASH_SHA3_256)
        return false;
    struct zanireg_hash hash = { .kind = ZANIREG_HASH_SHA3_256, .bytes = {0} };
    if (!zanireg_sha3_256(data, len, hash.bytes))
        return false;
    *out = hash;
    return true;
}

static uint64_t zanir_rotate_left(uint64_t value, unsigned bits)
{
    return bits ? value << bits | value >> (64 - bits) : value;
}

static void zanir_keccak_round(uint64_t s[25], uint64_t constant)
{
    uint64_t c[5], d[5], b[25];
    for (unsigned x = 0; x < 5; ++x)
        c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
    for (unsigned x = 0; x < 5; ++x)
        d[x] = c[(x + 4) % 5] ^ zanir_rotate_left(c[(x + 1) % 5], 1);
    for (unsigned y = 0; y < 5; ++y) {
        for (unsigned x = 0; x < 5; ++x) {
            unsigned i = x + 5 * y;
            b[y + 5 * ((2 * x + 3 * y) % 5)] =
                zanir_rotate_left(s[i] ^ d[x], zanir_rotation[i]);
        }
    }
    for (unsigned y = 0; y < 5; ++y) {
        for (unsigned x = 0; x < 5; ++x)
            s[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
    }
    s[0] ^= constant;
}

static void zanir_sha3_block(struct zani_sha3 *ctx, const uint8_t block[136])
{
    for (unsigned lane = 0; lane < 17; ++lane) {
        uint64_t value = 0;
        for (unsigned byte = 0; byte < 8; ++byte)
            value |= (uint64_t)block[8 * lane + byte] << (8 * byte);
        ctx->state[lane] ^= value;
    }
    for (unsigned round = 0; round < 24; ++round)
        zanir_keccak_round(ctx->state, zanir_round_constant[round]);
}

void zanir_sha3_init(struct zani_sha3 *ctx)
{
    memset(ctx, 0, sizeof *ctx);
}

void zanir_sha3_update(struct zani_sha3 *ctx, const void *data, size_t len)
{
    const uint8_t *p = data;
    while (len) {
        size_t chunk = 136 - ctx->fill;
        if (chunk > len)
            chunk = len;
        memcpy(ctx->block + ctx->fill, p, chunk);
        ctx->fill += chunk;
        p += chunk;
        len -= chunk;
        if (ctx->fill == 136) {
            zanir_sha3_block(ctx, ctx->block);
            ctx->fill = 0;
        }
    }
}

void zanir_sha3_final(struct zani_sha3 *ctx, uint8_t out[ZANIREG_CHECKSUM_BYTES])
{
    memset(ctx->block + ctx->fill, 0, 136 - ctx->fill);
    ctx->block[ctx->fill] = 0x06;
    ctx->block[135] |= 0x80;
    zanir_sha3_block(ctx, ctx->block);
    for (unsigned i = 0; i < ZANIREG_CHECKSUM_BYTES; ++i)
        out[i] = (uint8_t)(ctx->state[i / 8] >> (8 * (i % 8)));
    memset(ctx, 0, sizeof *ctx);
}

bool zanireg_sha3_256(const void *data, size_t len, uint8_t out[ZANIREG_CHECKSUM_BYTES])
{
    if (!out || (len && !data) || zanir_overlaps(data, len, out, ZANIREG_CHECKSUM_BYTES))
        return false;
    struct zani_sha3 ctx;
    zanir_sha3_init(&ctx);
    zanir_sha3_update(&ctx, data, len);
    zanir_sha3_final(&ctx, out);
    return true;
}

static bool zanir_zero_from(const struct zanireg_hash *hash, unsigned from)
{
    for (unsigned i = from; i < ZANIREG_HASH_BYTES; ++i)
        if (hash->bytes[i] != 0)
            return false;
    return true;
}

/* Strict form used by the loader: unused digest bytes must already be zero. */
bool zanir_hash_canonical(const struct zanireg_hash *hash)
{
    switch (hash->kind) {
    case ZANIREG_HASH_NONE:
        return zanir_zero_from(hash, 0);
    case ZANIREG_HASH_FNV1A64:
        return zanir_zero_from(hash, 8);
    case ZANIREG_HASH_SHA3_256:
        return true;
    default:
        return false;
    }
}

void zanir_hash_normalize(struct zanireg_hash *hash)
{
    if (hash->kind == ZANIREG_HASH_FNV1A64)
        memset(hash->bytes + 8, 0, ZANIREG_HASH_BYTES - 8);
    else if (hash->kind == ZANIREG_HASH_NONE)
        memset(hash->bytes, 0, ZANIREG_HASH_BYTES);
}

/* Semantic form used when a record is added: only the kind is judged. */
bool zanir_content_ok(const struct zanireg_hash *hash, bool allow_none)
{
    bool digest = hash->kind == ZANIREG_HASH_FNV1A64 || hash->kind == ZANIREG_HASH_SHA3_256;
    return digest || (allow_none && hash->kind == ZANIREG_HASH_NONE);
}
