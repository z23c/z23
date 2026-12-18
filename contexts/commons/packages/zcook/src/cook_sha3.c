/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * SHA3-256: Keccak-f[1600], rate 136 bytes, domain padding 0x06.
 */
#include "zcook_internal.h"
#include <string.h>

enum { ZCOOK_RATE = 136 };

static uint64_t rotl(uint64_t v, unsigned n)
{
    return n ? (v << n) | (v >> (64 - n)) : v;
}

static void theta(uint64_t a[25])
{
    uint64_t c[5];
    for (unsigned x = 0; x < 5; ++x)
        c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    for (unsigned x = 0; x < 5; ++x) {
        uint64_t d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
        for (unsigned y = 0; y < 25; y += 5)
            a[x + y] ^= d;
    }
}

static void rho_pi(uint64_t a[25])
{
    static const uint8_t rot[24] = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
                                    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44};
    static const uint8_t dst[24] = {10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
                                    15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1};
    uint64_t carry = a[1];
    for (unsigned i = 0; i < 24; ++i) {
        uint64_t next = a[dst[i]];
        a[dst[i]] = rotl(carry, rot[i]);
        carry = next;
    }
}

static void chi(uint64_t a[25])
{
    for (unsigned y = 0; y < 25; y += 5) {
        uint64_t row[5];
        memcpy(row, a + y, sizeof row);
        for (unsigned x = 0; x < 5; ++x)
            a[x + y] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5]);
    }
}

static void permute(uint64_t a[25])
{
    static const uint64_t rc[24] = {
        0x0000000000000001u, 0x0000000000008082u, 0x800000000000808au, 0x8000000080008000u,
        0x000000000000808bu, 0x0000000080000001u, 0x8000000080008081u, 0x8000000000008009u,
        0x000000000000008au, 0x0000000000000088u, 0x0000000080008009u, 0x000000008000000au,
        0x000000008000808bu, 0x800000000000008bu, 0x8000000000008089u, 0x8000000000008003u,
        0x8000000000008002u, 0x8000000000000080u, 0x000000000000800au, 0x800000008000000au,
        0x8000000080008081u, 0x8000000000008080u, 0x0000000080000001u, 0x8000000080008008u};
    for (unsigned round = 0; round < 24; ++round) {
        theta(a);
        rho_pi(a);
        chi(a);
        a[0] ^= rc[round];
    }
}

static void absorb_byte(struct zcook_sha3 *s, uint32_t at, uint8_t byte)
{
    s->lane[at / 8] ^= (uint64_t)byte << (8 * (at % 8));
}

void zcook_sha3_init(struct zcook_sha3 *s)
{
    memset(s, 0, sizeof *s);
}

void zcook_sha3_update(struct zcook_sha3 *s, const void *data, size_t n)
{
    const uint8_t *p = data;
    for (size_t i = 0; i < n; ++i) {
        absorb_byte(s, s->pos, p[i]);
        if (++s->pos == ZCOOK_RATE) {
            permute(s->lane);
            s->pos = 0;
        }
    }
}

static void update_le(struct zcook_sha3 *s, uint64_t v, unsigned bytes)
{
    uint8_t le[8];
    for (unsigned i = 0; i < bytes; ++i)
        le[i] = (uint8_t)(v >> (8 * i));
    zcook_sha3_update(s, le, bytes);
}

void zcook_sha3_u32(struct zcook_sha3 *s, uint32_t v)
{
    update_le(s, v, 4);
}

void zcook_sha3_u64(struct zcook_sha3 *s, uint64_t v)
{
    update_le(s, v, 8);
}

void zcook_sha3_final(struct zcook_sha3 *s, struct zcook_hash *out)
{
    absorb_byte(s, s->pos, 0x06);
    absorb_byte(s, ZCOOK_RATE - 1, 0x80);
    permute(s->lane);
    for (unsigned i = 0; i < ZCOOK_HASH_BYTES; ++i)
        out->b[i] = (uint8_t)(s->lane[i / 8] >> (8 * (i % 8)));
}

enum zcook_status zcook_hash_bytes(const void *data, size_t n, struct zcook_hash *out)
{
    if (!out || (n && !data))
        return ZCOOK_ERR_ARG;
    struct zcook_sha3 s;
    zcook_sha3_init(&s);
    zcook_sha3_update(&s, data, n);
    zcook_sha3_final(&s, out);
    return ZCOOK_OK;
}
