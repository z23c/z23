/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZWTH_INTERNAL_H
#define ZWTH_INTERNAL_H

#include "zweathering/zweathering.h"

static inline __attribute__((unused)) int zwth_badf(float x)
{
    return x != x || x > 1.0e30f || x < -1.0e30f;
}

static inline __attribute__((unused)) float zwth_clampf(float x, float a, float b)
{
    if (x < a)
        return a;
    if (x > b)
        return b;
    return x;
}

static inline __attribute__((unused)) float zwth_fade(float t)
{
    return t * t * (3.0f - 2.0f * t);
}

static inline __attribute__((unused)) float zwth_fract(float x)
{
    float w = x - (float)(int)x;
    if (w < 0.0f)
        w += 1.0f;
    if (w >= 1.0f)
        w = 0.0f;
    return w;
}

static inline __attribute__((unused)) int zwth_imod(int a, int m)
{
    int r;
    if (m <= 0)
        return 0;
    r = a % m;
    if (r < 0)
        r += m;
    return r;
}

static inline __attribute__((unused)) int zwth_dim_ok(uint32_t w, uint32_t h)
{
    if (w == 0u || h == 0u)
        return 0;
    if (w > 4096u || h > 4096u)
        return 0;
    return 1;
}

static inline __attribute__((unused)) int zwth_unit(float x)
{
    if (zwth_badf(x))
        return 0;
    if (x < 0.0f || x > 1.0f)
        return 0;
    return 1;
}

static inline __attribute__((unused)) uint32_t zwth_hash_u32(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

static inline __attribute__((unused)) uint32_t zwth_seed32(uint64_t seed)
{
    uint32_t lo = (uint32_t)seed;
    uint32_t hi = (uint32_t)(seed >> 32);
    return zwth_hash_u32(lo ^ zwth_hash_u32(hi));
}

static inline __attribute__((unused)) float zwth_hash01(uint32_t x, uint32_t y,
                                                       uint32_t seed)
{
    uint32_t h = zwth_hash_u32(x ^ zwth_hash_u32(y ^ zwth_hash_u32(seed)));
    return (float)(h >> 8) * (1.0f / 16777216.0f);
}

static inline __attribute__((unused)) float zwth_vnoise(float u, float v,
                                                       int cells_x, int cells_y,
                                                       uint32_t seed)
{
    float su = u * (float)cells_x;
    float sv = v * (float)cells_y;
    int x0 = (int)su;
    int y0 = (int)sv;
    float fx = su - (float)x0;
    float fy = sv - (float)y0;
    float ux = zwth_fade(fx);
    float uy = zwth_fade(fy);
    int x1 = zwth_imod(x0 + 1, cells_x);
    int y1 = zwth_imod(y0 + 1, cells_y);
    float a, b, c, d, ab, cd;
    x0 = zwth_imod(x0, cells_x);
    y0 = zwth_imod(y0, cells_y);
    a = zwth_hash01((uint32_t)x0, (uint32_t)y0, seed);
    b = zwth_hash01((uint32_t)x1, (uint32_t)y0, seed);
    c = zwth_hash01((uint32_t)x0, (uint32_t)y1, seed);
    d = zwth_hash01((uint32_t)x1, (uint32_t)y1, seed);
    ab = a + (b - a) * ux;
    cd = c + (d - c) * ux;
    return ab + (cd - ab) * uy;
}

static inline __attribute__((unused)) int
zwth_overlap(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t aa, bb, ae, be;
    if (a == 0 || b == 0 || na == 0u || nb == 0u)
        return 0;
    aa = (uintptr_t)a;
    bb = (uintptr_t)b;
    ae = aa + (uintptr_t)na;
    be = bb + (uintptr_t)nb;
    return aa < be && bb < ae;
}

struct zwth_dig {
    uint64_t st[4];
    uint8_t buf[32];
    size_t nbuf;
    size_t total;
};

static inline __attribute__((unused)) uint64_t zwth_rotl64(uint64_t x, unsigned n)
{
    return (x << n) | (x >> (64u - n));
}

static inline __attribute__((unused)) uint64_t zwth_load64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static inline __attribute__((unused)) void zwth_store64(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static inline __attribute__((unused)) void zwth_absorb(uint64_t st[4], const uint8_t block[32])
{
    uint64_t w0 = zwth_load64(block);
    uint64_t w1 = zwth_load64(block + 8);
    uint64_t w2 = zwth_load64(block + 16);
    uint64_t w3 = zwth_load64(block + 24);
    int r;
    st[0] ^= w0;
    st[1] ^= w1;
    st[2] ^= w2;
    st[3] ^= w3;
    for (r = 0; r < 6; r++) {
        uint64_t a = st[0] + st[1];
        uint64_t b = zwth_rotl64(st[1] ^ st[2], 13u);
        uint64_t c = st[2] + st[3];
        uint64_t d = zwth_rotl64(st[3] ^ st[0], 29u);
        st[0] = a ^ d;
        st[1] = b + w0;
        st[2] = c ^ b;
        st[3] = d + w1;
        w0 = zwth_rotl64(w0 + w2, 7u);
        w1 ^= w3;
        w2 = zwth_rotl64(w2, 11u);
        w3 += 0x9e3779b97f4a7c15ull;
    }
}

static inline __attribute__((unused)) void zwth_dig_init(struct zwth_dig *d)
{
    d->st[0] = 0x243f6a8885a308d3ull;
    d->st[1] = 0x13198a2e03707344ull;
    d->st[2] = 0xa4093822299f31d0ull;
    d->st[3] = 0x082efa98ec4e6c89ull;
    d->nbuf = 0;
    d->total = 0;
}

static inline __attribute__((unused)) void
zwth_dig_update(struct zwth_dig *d, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    while (len > 0u) {
        size_t space = 32u - d->nbuf;
        size_t take = space;
        size_t i;
        if (len < space)
            take = len;
        for (i = 0; i < take; i++)
            d->buf[d->nbuf + i] = p[i];
        d->nbuf += take;
        p += take;
        len -= take;
        d->total += take;
        if (d->nbuf == 32u) {
            zwth_absorb(d->st, d->buf);
            d->nbuf = 0;
        }
    }
}

static inline __attribute__((unused)) void zwth_dig_final(struct zwth_dig *d, uint8_t out[32])
{
    size_t i;
    d->buf[d->nbuf] = 0x80u;
    for (i = d->nbuf + 1u; i < 32u; i++)
        d->buf[i] = 0;
    d->st[0] ^= (uint64_t)d->total;
    zwth_absorb(d->st, d->buf);
    for (i = 0; i < 4u; i++)
        zwth_store64(out + i * 8u, d->st[i]);
}

static inline __attribute__((unused)) void zwth_dig_u32(struct zwth_dig *d, uint32_t v)
{
    uint8_t b[4];
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8);
    b[2] = (uint8_t)(v >> 16);
    b[3] = (uint8_t)(v >> 24);
    zwth_dig_update(d, b, 4);
}

#endif
