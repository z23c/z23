/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbmptga_util.h"

#include <string.h>

uint16_t zbt_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

uint32_t zbt_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void zbt_w16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

void zbt_w32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

int zbt_overlap(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t pa, pb;
    if (na == 0u || nb == 0u) return 0;
    pa = (uintptr_t)a;
    pb = (uintptr_t)b;
    if (pa > UINTPTR_MAX - na || pb > UINTPTR_MAX - nb) return 1;
    return pa < pb + nb && pb < pa + na;
}

int zbt_put(uint8_t *dst, size_t cap, size_t *at,
            const void *pix, size_t pix_n, const void *src, size_t n)
{
    if (*at > cap || n > cap - *at) return ZBMPTGA_ERR_SMALL;
    if (n > 0u && zbt_overlap(pix, pix_n, dst + *at, n)) return ZBMPTGA_ERR_ALIAS;
    if (n > 0u) memcpy(dst + *at, src, n);
    *at += n;
    return ZBMPTGA_OK;
}

int zbt_pix_bytes(uint32_t w, uint32_t h, uint32_t ch, uint32_t *bytes)
{
    uint32_t row;
    if (w == 0u || h == 0u) return ZBMPTGA_ERR_RANGE;
    if (ch != 3u && ch != 4u) return ZBMPTGA_ERR_RANGE;
    if (w > UINT32_MAX / ch) return ZBMPTGA_ERR_OVERFLOW;
    row = w * ch;
    if (h > UINT32_MAX / row) return ZBMPTGA_ERR_OVERFLOW;
    *bytes = row * h;
    return ZBMPTGA_OK;
}

int zbt_depth(int depth, uint32_t *ch)
{
    if (depth == ZBMPTGA_RGB24) {
        *ch = 3u;
        return ZBMPTGA_OK;
    }
    if (depth == ZBMPTGA_RGBA32) {
        *ch = 4u;
        return ZBMPTGA_OK;
    }
    return ZBMPTGA_ERR_RANGE;
}

int zbt_orient(int orient, int *top)
{
    if (orient == ZBMPTGA_BOTTOM_UP) {
        *top = 0;
        return ZBMPTGA_OK;
    }
    if (orient == ZBMPTGA_TOP_DOWN) {
        *top = 1;
        return ZBMPTGA_OK;
    }
    return ZBMPTGA_ERR_RANGE;
}

void zbt_pack(const uint8_t *src, uint32_t ch, uint8_t *dst)
{
    dst[0] = src[2];
    dst[1] = src[1];
    dst[2] = src[0];
    if (ch == 4u) dst[3] = src[3];
}

void zbt_unpack(const uint8_t *src, uint32_t ch, uint8_t *dst)
{
    dst[0] = src[2];
    dst[1] = src[1];
    dst[2] = src[0];
    if (ch == 4u) dst[3] = src[3];
}

size_t zbt_index(uint32_t i, uint32_t w, uint32_t h, int top)
{
    uint32_t y = i / w;
    uint32_t x = i - y * w;
    uint32_t sy = top ? y : h - 1u - y;
    return (size_t)sy * w + x;
}

uint64_t zbmptga_digest(const uint8_t *data, size_t n)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    size_t i;
    if (!data) return hash;
    for (i = 0; i < n; i++) {
        hash ^= data[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}
