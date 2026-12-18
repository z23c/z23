/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpng_internal.h"

#include <string.h>

const char *zpng_status_str(int status)
{
    switch (status) {
    case ZPNG_OK: return "ok";
    case ZPNG_ERR_NULL: return "null";
    case ZPNG_ERR_RANGE: return "range";
    case ZPNG_ERR_FORMAT: return "format";
    case ZPNG_ERR_TRUNC: return "truncated";
    case ZPNG_ERR_OVERFLOW: return "overflow";
    case ZPNG_ERR_SMALL: return "small";
    case ZPNG_ERR_CRC: return "crc";
    case ZPNG_ERR_ADLER: return "adler";
    case ZPNG_ERR_FILTER: return "filter";
    case ZPNG_ERR_ALIAS: return "alias";
    default: return "error";
    }
}

uint32_t zpng_crc32(const uint8_t *data, size_t len)
{
    uint32_t c = 0xffffffffu;
    size_t i;
    if (!data && len) return 0;
    for (i = 0; i < len; i++) {
        int b;
        c ^= data[i];
        for (b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1u)));
    }
    return c ^ 0xffffffffu;
}

uint32_t zpng_adler32(const uint8_t *data, size_t len)
{
    uint32_t s1 = 1u, s2 = 0u;
    size_t i;
    if (!data && len) return 0;
    for (i = 0; i < len; i++) {
        s1 += data[i];
        if (s1 >= 65521u) s1 -= 65521u;
        s2 += s1;
        if (s2 >= 65521u) s2 -= 65521u;
    }
    return (s2 << 16) | s1;
}

uint64_t zpng_fnv1a64(const uint8_t *data, size_t len)
{
    uint64_t h = UINT64_C(14695981039346656037);
    size_t i;
    if (!data && len) return h;
    for (i = 0; i < len; i++) {
        h ^= data[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

uint32_t zpngi_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

void zpngi_put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

int zpngi_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t as, ae, bs, be;
    if (!a || !b) return 1;
    if (an == 0 || bn == 0) return 0;
    as = (uintptr_t)a;
    bs = (uintptr_t)b;
    if (an > UINTPTR_MAX - as || bn > UINTPTR_MAX - bs) return 1;
    ae = as + an;
    be = bs + bn;
    return as < be && bs < ae;
}

int zpngi_measure(uint32_t w, uint32_t h, uint8_t ch, size_t *pix, size_t *raw)
{
    size_t row, scan;
    if (ch != 3u && ch != 4u) return ZPNG_ERR_FORMAT;
    if (w == 0u || h == 0u) return ZPNG_ERR_RANGE;
    if (w > (uint32_t)ZPNG_MAX_DIM || h > (uint32_t)ZPNG_MAX_DIM)
        return ZPNG_ERR_OVERFLOW;
    row = (size_t)w * (size_t)ch;
    scan = row + 1u;
    if (h > SIZE_MAX / scan) return ZPNG_ERR_OVERFLOW;
    if (pix) *pix = (size_t)h * row;
    if (raw) *raw = (size_t)h * scan;
    return ZPNG_OK;
}
