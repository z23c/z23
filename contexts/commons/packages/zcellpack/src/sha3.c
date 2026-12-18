/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcellpack_internal.h"

#include <string.h>

#define ZCP_SHA3_RATE 136u

static uint64_t rotate(uint64_t x, unsigned n)
{
    return (x << n) | (x >> (64 - n));
}

static void permute(uint64_t a[25])
{
    static const unsigned shift[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };
    static const unsigned lane[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };
    static const uint64_t rc[24] = {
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
    for (unsigned round = 0; round < 24; ++round) {
        uint64_t b[5];
        for (unsigned x = 0; x < 5; ++x)
            b[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (unsigned i = 0; i < 25; ++i)
            a[i] ^= b[(i + 4) % 5] ^ rotate(b[(i + 1) % 5], 1);
        uint64_t previous = a[1];
        for (unsigned i = 0; i < 24; ++i) {
            uint64_t next = a[lane[i]];
            a[lane[i]] = rotate(previous, shift[i]);
            previous = next;
        }
        for (unsigned i = 0; i < 25; i += 5) {
            memcpy(b, a + i, sizeof b);
            for (unsigned x = 0; x < 5; ++x)
                a[i + x] ^= ~b[(x + 1) % 5] & b[(x + 2) % 5];
        }
        a[0] ^= rc[round];
    }
}

static void absorb(zcp_sha3 *sha, size_t position, uint8_t byte)
{
    sha->state[position / 8] ^= (uint64_t)byte << (8 * (position % 8));
}

void zcp_sha3_init(zcp_sha3 *sha)
{
    memset(sha, 0, sizeof *sha);
}

void zcp_sha3_update(zcp_sha3 *sha, const void *data, size_t size)
{
    const uint8_t *bytes = data;
    for (size_t i = 0; i < size; ++i) {
        absorb(sha, sha->used++, bytes[i]);
        if (sha->used == ZCP_SHA3_RATE) {
            permute(sha->state);
            sha->used = 0;
        }
    }
}

void zcp_sha3_final(zcp_sha3 *sha, uint8_t out[32])
{
    absorb(sha, sha->used, 0x06);
    absorb(sha, ZCP_SHA3_RATE - 1, 0x80);
    permute(sha->state);
    for (unsigned i = 0; i < 32; ++i)
        out[i] = (uint8_t)(sha->state[i / 8] >> (8 * (i % 8)));
}

void zcp_sha3_256(const void *data, size_t size, uint8_t out[32])
{
    zcp_sha3 sha;
    zcp_sha3_init(&sha);
    zcp_sha3_update(&sha, data, size);
    zcp_sha3_final(&sha, out);
}
