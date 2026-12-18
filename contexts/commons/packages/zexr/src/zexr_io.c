/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zexr_internal.h"

#include <string.h>

void zexr_wr_bytes(struct zexr_wr *w, const void *s, size_t n)
{
    if (w->err != ZEXR_OK) return;
    if (n > SIZE_MAX - w->i) {
        w->err = ZEXR_ERR_OVERFLOW;
        return;
    }
    if (w->p != NULL) {
        if (w->i > w->cap || n > w->cap - w->i) {
            w->err = ZEXR_ERR_SMALL;
            return;
        }
        if (n != 0u) memcpy(w->p + w->i, s, n);
    }
    w->i += n;
}

void zexr_wr_u8(struct zexr_wr *w, uint8_t v)
{
    zexr_wr_bytes(w, &v, 1);
}

void zexr_wr_u16(struct zexr_wr *w, uint16_t v)
{
    uint8_t b[2];
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8);
    zexr_wr_bytes(w, b, 2);
}

void zexr_wr_u32(struct zexr_wr *w, uint32_t v)
{
    uint8_t b[4];
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8);
    b[2] = (uint8_t)(v >> 16);
    b[3] = (uint8_t)(v >> 24);
    zexr_wr_bytes(w, b, 4);
}

void zexr_wr_u64(struct zexr_wr *w, uint64_t v)
{
    uint8_t b[8];
    int i;
    for (i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (8 * i));
    zexr_wr_bytes(w, b, 8);
}

void zexr_wr_i32(struct zexr_wr *w, int32_t v)
{
    uint32_t u;
    memcpy(&u, &v, 4);
    zexr_wr_u32(w, u);
}

int zexr_rd_u8(struct zexr_rd *r, uint8_t *o)
{
    if (r->i >= r->n) return ZEXR_ERR_TRUNC;
    *o = r->p[r->i];
    r->i++;
    return ZEXR_OK;
}

int zexr_rd_u32(struct zexr_rd *r, uint32_t *o)
{
    uint8_t b0, b1, b2, b3;
    int rc = zexr_rd_u8(r, &b0);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_rd_u8(r, &b1);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_rd_u8(r, &b2);
    if (rc != ZEXR_OK) return rc;
    rc = zexr_rd_u8(r, &b3);
    if (rc != ZEXR_OK) return rc;
    *o = (uint32_t)b0 | ((uint32_t)b1 << 8) | ((uint32_t)b2 << 16) |
         ((uint32_t)b3 << 24);
    return ZEXR_OK;
}

int zexr_rd_i32(struct zexr_rd *r, int32_t *o)
{
    uint32_t u;
    int rc = zexr_rd_u32(r, &u);
    if (rc != ZEXR_OK) return rc;
    memcpy(o, &u, 4);
    return ZEXR_OK;
}

int zexr_box_span(int32_t a, int32_t b, uint32_t *span)
{
    int64_t d;
    if (span == NULL) return ZEXR_ERR_NULL;
    if (b < a) return ZEXR_ERR_RANGE;
    d = (int64_t)b - (int64_t)a + 1;
    if (d > 2147483647) return ZEXR_ERR_OVERFLOW;
    *span = (uint32_t)d;
    return ZEXR_OK;
}

int zexr_row_bytes(uint32_t width, uint8_t ch, uint8_t pixel, uint32_t *row)
{
    uint32_t bps;
    uint64_t n;
    if (row == NULL) return ZEXR_ERR_NULL;
    bps = (pixel == ZEXR_FLOAT) ? 4u : 2u;
    if (ch == 0u || width > UINT32_MAX / ch) return ZEXR_ERR_OVERFLOW;
    n = (uint64_t)width * ch;
    if (n > UINT32_MAX / bps) return ZEXR_ERR_OVERFLOW;
    n *= bps;
    if (n > 2147483647u) return ZEXR_ERR_OVERFLOW;
    *row = (uint32_t)n;
    return ZEXR_OK;
}

int zexr_float_count(uint32_t w, uint32_t h, uint8_t ch, uint64_t *n)
{
    uint64_t a;
    if (n == NULL) return ZEXR_ERR_NULL;
    if (w != 0u && h > UINT64_MAX / w) return ZEXR_ERR_OVERFLOW;
    a = (uint64_t)w * h;
    if (ch != 0u && a > UINT64_MAX / (uint64_t)ch) return ZEXR_ERR_OVERFLOW;
    a *= ch;
    if ((uint64_t)(size_t)a != a) return ZEXR_ERR_OVERFLOW;
    *n = a;
    return ZEXR_OK;
}

int zexr_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t aa, bb;
    if (an == 0u || bn == 0u || a == NULL || b == NULL) return 0;
    aa = (uintptr_t)a;
    bb = (uintptr_t)b;
    if (aa <= bb) return (bb - aa) < an;
    return (aa - bb) < bn;
}
