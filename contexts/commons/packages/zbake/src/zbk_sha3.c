/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * SHA3-256 (FIPS 202): Keccak-f[1600], rate 136 bytes, domain byte 0x06.
 */
#include "zbk_internal.h"

enum { ZBK_RATE = 136 };

static uint64_t rotl(uint64_t x, unsigned n)
{
    return n == 0 ? x : (x << n) | (x >> (64 - n));
}

static void theta(uint64_t a[25])
{
    uint64_t c[5];
    for (int x = 0; x < 5; ++x)
        c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    for (int x = 0; x < 5; ++x) {
        uint64_t d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
        for (int y = 0; y < 25; y += 5)
            a[x + y] ^= d;
    }
}

static void rho_pi(uint64_t a[25])
{
    static const unsigned rot[24] = {1,  3,  6,  10, 15, 21, 28, 36,
                                     45, 55, 2,  14, 27, 41, 56, 8,
                                     25, 43, 62, 18, 39, 61, 20, 44};
    static const unsigned lane[24] = {10, 7,  11, 17, 18, 3,  5,  16,
                                      8,  21, 24, 4,  15, 23, 19, 13,
                                      12, 2,  20, 14, 22, 9,  6,  1};
    uint64_t cur = a[1];
    for (int i = 0; i < 24; ++i) {
        uint64_t next = a[lane[i]];
        a[lane[i]] = rotl(cur, rot[i]);
        cur = next;
    }
}

static void chi(uint64_t a[25])
{
    for (int y = 0; y < 25; y += 5) {
        uint64_t row[5];
        for (int x = 0; x < 5; ++x)
            row[x] = a[y + x];
        for (int x = 0; x < 5; ++x)
            a[y + x] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5]);
    }
}

static void permute(uint64_t a[25])
{
    static const uint64_t rc[24] = {
        0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull,
        0x8000000080008000ull, 0x000000000000808bull, 0x0000000080000001ull,
        0x8000000080008081ull, 0x8000000000008009ull, 0x000000000000008aull,
        0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
        0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull,
        0x8000000000008003ull, 0x8000000000008002ull, 0x8000000000000080ull,
        0x000000000000800aull, 0x800000008000000aull, 0x8000000080008081ull,
        0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull};
    for (int round = 0; round < 24; ++round) {
        theta(a);
        rho_pi(a);
        chi(a);
        a[0] ^= rc[round];
    }
}

static void absorb_byte(struct zbk_sha3 *s, size_t pos, uint8_t b)
{
    s->a[pos / 8] ^= (uint64_t)b << (8 * (pos % 8));
}

void zbk_sha3_init(struct zbk_sha3 *s)
{
    for (int i = 0; i < 25; ++i)
        s->a[i] = 0;
    s->fill = 0;
}

void zbk_sha3_update(struct zbk_sha3 *s, const void *data, size_t n)
{
    const uint8_t *p = data;
    for (size_t i = 0; i < n; ++i) {
        absorb_byte(s, s->fill, p[i]);
        if (++s->fill == ZBK_RATE) {
            permute(s->a);
            s->fill = 0;
        }
    }
}

void zbk_sha3_u32(struct zbk_sha3 *s, uint32_t v)
{
    uint8_t b[4];
    for (int i = 0; i < 4; ++i)
        b[i] = (uint8_t)(v >> (8 * i));
    zbk_sha3_update(s, b, sizeof b);
}

void zbk_sha3_final(struct zbk_sha3 *s, uint8_t out[ZBK_HASH_LEN])
{
    absorb_byte(s, s->fill, 0x06);
    absorb_byte(s, ZBK_RATE - 1, 0x80);
    permute(s->a);
    for (int i = 0; i < ZBK_HASH_LEN; ++i)
        out[i] = (uint8_t)(s->a[i / 8] >> (8 * (i % 8)));
}
