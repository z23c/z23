/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflac_internal.h"

#include <limits.h>
#include <string.h>

void zf_rd_init(zf_rd *r, const uint8_t *p, size_t n, size_t off)
{
    r->p = p;
    r->n = n;
    r->i = off;
    r->b = 0;
    r->err = 0;
}

uint32_t zf_get(zf_rd *r, unsigned nbits)
{
    uint32_t v = 0;

    if (r->err)
        return 0;
    if (nbits > 32u) {
        r->err = ZFLAC_ERR_HEADER;
        return 0;
    }
    while (nbits > 0u) {
        unsigned have, take;
        uint32_t chunk;

        if (r->i >= r->n) {
            r->err = ZFLAC_ERR_TRUNC;
            return 0;
        }
        have = 8u - r->b;
        take = nbits;
        if (take > have)
            take = have;
        chunk = (uint32_t)((r->p[r->i] << r->b) & 0xffu);
        chunk >>= (8u - take);
        v = (v << take) | chunk;
        r->b += take;
        nbits -= take;
        if (r->b == 8u) {
            r->b = 0;
            r->i++;
        }
    }
    return v;
}

int zf_align(zf_rd *r)
{
    unsigned left;
    uint32_t pad;

    if (r->err)
        return 0;
    if (r->b == 0u)
        return 1;
    left = 8u - r->b;
    pad = zf_get(r, left);
    if (r->err)
        return 0;
    if (pad != 0u) {
        r->err = ZFLAC_ERR_HEADER;
        return 0;
    }
    return 1;
}

int32_t zf_sext(uint32_t u, unsigned bits)
{
    uint32_t sign;

    if (bits == 0u || bits > 32u)
        return 0;
    if (bits == 32u)
        return (int32_t)u;
    sign = 1u << (bits - 1u);
    u &= (sign << 1) - 1u;
    if (u & sign)
        u |= ~((1u << bits) - 1u);
    return (int32_t)u;
}

uint8_t zf_crc8(const uint8_t *p, size_t n)
{
    uint8_t crc = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        unsigned b;

        crc ^= p[i];
        for (b = 0; b < 8u; b++) {
            if (crc & 0x80u)
                crc = (uint8_t)((crc << 1) ^ 0x07u);
            else
                crc = (uint8_t)(crc << 1);
        }
    }
    return crc;
}

uint16_t zf_crc16(const uint8_t *p, size_t n)
{
    uint16_t crc = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        unsigned b;

        crc ^= (uint16_t)((uint16_t)p[i] << 8);
        for (b = 0; b < 8u; b++) {
            if (crc & 0x8000u)
                crc = (uint16_t)((crc << 1) ^ 0x8005u);
            else
                crc = (uint16_t)(crc << 1);
        }
    }
    return crc;
}

static unsigned zf_utf_len(uint8_t lead)
{
    unsigned n = 0;

    if ((lead & 0x80u) == 0u)
        return 1u;
    while (lead & 0x80u) {
        n++;
        lead = (uint8_t)(lead << 1);
        if (n > 7u)
            break;
    }
    if (n < 2u || n > 7u)
        return 0u;
    return n;
}

static uint64_t zf_utf_min(unsigned n)
{
    static const uint64_t k[8] = {
        0, 0, 0x80ull, 0x800ull, 0x10000ull, 0x200000ull, 0x4000000ull,
        0x80000000ull
    };

    if (n > 7u)
        return 0;
    return k[n];
}

static int zf_utf_cont(zf_rd *r, unsigned n, uint64_t *v)
{
    unsigned i;

    for (i = 1; i < n; i++) {
        uint32_t c = zf_get(r, 8);

        if (r->err)
            return 0;
        if ((c & 0xc0u) != 0x80u) {
            r->err = ZFLAC_ERR_UTF8;
            return 0;
        }
        *v = (*v << 6) | (c & 0x3fu);
    }
    return 1;
}

int zf_utf8(zf_rd *r, uint64_t *out)
{
    uint32_t lead;
    unsigned n;
    uint64_t v;

    if (r->err)
        return 0;
    if (r->b != 0u) {
        r->err = ZFLAC_ERR_UTF8;
        return 0;
    }
    lead = zf_get(r, 8);
    if (r->err)
        return 0;
    n = zf_utf_len((uint8_t)lead);
    if (n == 0u) {
        r->err = ZFLAC_ERR_UTF8;
        return 0;
    }
    if (n == 1u)
        v = lead & 0x7fu;
    else
        v = lead & ((1u << (7u - n)) - 1u);
    if (!zf_utf_cont(r, n, &v))
        return 0;
    if (n > 1u && v < zf_utf_min(n)) {
        r->err = ZFLAC_ERR_UTF8;
        return 0;
    }
    *out = v;
    return 1;
}

int zf_i64_add(int64_t a, int64_t b, int64_t *out)
{
    if (b >= 0) {
        if (a > INT64_MAX - b)
            return 0;
    } else if (a < INT64_MIN - b) {
        return 0;
    }
    *out = a + b;
    return 1;
}

int64_t zf_asr(int64_t v, unsigned n)
{
    uint64_t u;

    if (n == 0u)
        return v;
    if (n >= 63u)
        return v < 0 ? (int64_t)-1 : (int64_t)0;
    if (v >= 0)
        return v >> n;
    u = (uint64_t)v >> n;
    u |= ~0ull << (64u - n);
    memcpy(&v, &u, sizeof v);
    return v;
}

int zf_shl_ok(int64_t v, unsigned n, int64_t *out)
{
    uint64_t u;
    int64_t lim;

    if (n == 0u) {
        *out = v;
        return 1;
    }
    if (n >= 63u)
        return 0;
    if (v > (INT64_MAX >> n))
        return 0;
    lim = INT64_MIN / ((int64_t)1 << n);
    if (v < lim)
        return 0;
    u = (uint64_t)v << n;
    memcpy(out, &u, sizeof *out);
    return 1;
}
