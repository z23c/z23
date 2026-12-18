/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* SHA3-256 adapted from zanireg/src/zani_hash.c. */
#include "zshadercache/zshadercache.h"
#include <string.h>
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

struct zani_sha3 {
    uint64_t state[25];
    uint8_t block[136];
    size_t fill;
};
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

static void zanir_sha3_init(struct zani_sha3 *ctx)
{
    memset(ctx, 0, sizeof *ctx);
}

static void zanir_sha3_update(struct zani_sha3 *ctx, const void *data, size_t len)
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

static void zanir_sha3_final(struct zani_sha3 *ctx, uint8_t out[32])
{
    memset(ctx->block + ctx->fill, 0, 136 - ctx->fill);
    ctx->block[ctx->fill] = 0x06;
    ctx->block[135] |= 0x80;
    zanir_sha3_block(ctx, ctx->block);
    for (unsigned i = 0; i < 32; ++i)
        out[i] = (uint8_t)(ctx->state[i / 8] >> (8 * (i % 8)));
    memset(ctx, 0, sizeof *ctx);
}

zsh_key zsh_hash(const void *data, size_t size)
{
    struct zani_sha3 ctx;
    zsh_key result;
    zanir_sha3_init(&ctx);
    zanir_sha3_update(&ctx, data, size);
    zanir_sha3_final(&ctx, result.bytes);
    return result;
}

zsh_key zsh_address(zsh_descriptor d)
{
    uint8_t bytes[85] = {'Z', 'S', 'H', '1', d.pipeline};
    memcpy(bytes + 5, d.source.bytes, 32);
    memcpy(bytes + 37, d.defines.bytes, 32);
    for (unsigned i = 0; i < 4; ++i) {
        bytes[69+i] = d.vendor >> (8*i);
        bytes[73+i] = d.device >> (8*i);
    }
    for (unsigned i = 0; i < 8; ++i)
        bytes[77+i] = d.driver >> (8*i);
    return zsh_hash(bytes, sizeof bytes);
}
