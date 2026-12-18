/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zglbpack_internal.h"

#include <string.h>

static int mul_ok(uint64_t a, uint64_t b, uint64_t *out)
{
    if (a != 0 && b > UINT64_MAX / a) return ZGLBPACK_ERR_OVERFLOW;
    *out = a * b;
    return ZGLBPACK_OK;
}

static int add_ok(uint64_t a, uint64_t b, uint64_t *out)
{
    if (a > UINT64_MAX - b) return ZGLBPACK_ERR_OVERFLOW;
    *out = a + b;
    return ZGLBPACK_OK;
}

static uint32_t comp_size(uint16_t t)
{
    if (t == ZGLBPACK_S8 || t == ZGLBPACK_U8) return 1u;
    if (t == ZGLBPACK_S16 || t == ZGLBPACK_U16) return 2u;
    if (t == ZGLBPACK_U32 || t == ZGLBPACK_F32) return 4u;
    return 0u;
}

static int shape_ok(uint16_t c)
{
    if (c == ZGLBPACK_SCALAR) return 1;
    if (c == ZGLBPACK_VEC2) return 1;
    if (c == ZGLBPACK_VEC3) return 1;
    if (c == ZGLBPACK_VEC4) return 1;
    if (c == ZGLBPACK_MAT4) return 1;
    return 0;
}

static int elem_of(const zglbpack_accessor *a, uint32_t *elem, uint32_t *cs)
{
    uint32_t c = comp_size(a->component_type);
    uint32_t e;
    if (c == 0 || !shape_ok(a->components)) return ZGLBPACK_ERR_TYPE;
    if (a->components > UINT32_MAX / c) return ZGLBPACK_ERR_OVERFLOW;
    e = c * (uint32_t)a->components;
    if (e == 0) return ZGLBPACK_ERR_TYPE;
    *elem = e;
    *cs = c;
    return ZGLBPACK_OK;
}

static int pick_stride(const zglbpack_view *v, const zglbpack_accessor *a, uint32_t elem,
                       uint64_t *stride)
{
    int explicit = 0;
    if (a->byte_stride != 0) explicit = 1;
    if (v->byte_stride != 0) explicit = 1;
    if (!explicit) {
        *stride = elem;
        return ZGLBPACK_OK;
    }
    if (a->byte_stride != 0) *stride = a->byte_stride;
    else *stride = v->byte_stride;
    if (*stride < elem) return ZGLBPACK_ERR_STRIDE;
    if ((*stride & 3u) != 0) return ZGLBPACK_ERR_ALIGN;
    return ZGLBPACK_OK;
}

static int align_ok(const zglbpack_view *v, const zglbpack_accessor *a, uint32_t cs, uint64_t base)
{
    if ((v->byte_offset & 3u) != 0) return ZGLBPACK_ERR_ALIGN;
    if ((a->byte_offset % cs) != 0) return ZGLBPACK_ERR_ALIGN;
    if ((base % cs) != 0) return ZGLBPACK_ERR_ALIGN;
    return ZGLBPACK_OK;
}

static int span_end(uint64_t base, uint64_t stride, uint64_t count, uint64_t elem, uint64_t limit,
                    uint64_t *end)
{
    uint64_t prod = 0;
    uint64_t last = 0;
    uint64_t tail = 0;
    uint64_t sum = 0;
    int rc = mul_ok(stride, count, &prod);
    if (rc) return rc;
    rc = add_ok(base, prod, &sum);
    if (rc) return rc;
    (void)sum;
    if (count == 0) {
        if (base > limit) return ZGLBPACK_ERR_RANGE;
        *end = base;
        return ZGLBPACK_OK;
    }
    rc = mul_ok(stride, count - 1u, &last);
    if (rc) return rc;
    rc = add_ok(last, elem, &tail);
    if (rc) return rc;
    rc = add_ok(base, tail, end);
    if (rc) return rc;
    if (*end > limit) return ZGLBPACK_ERR_RANGE;
    return ZGLBPACK_OK;
}

static int view_limit(const zglbpack_view *v, size_t bin_len, uint64_t *limit)
{
    uint64_t end = 0;
    int rc = add_ok(v->byte_offset, v->byte_length, &end);
    if (rc) return rc;
    if (end > bin_len) return ZGLBPACK_ERR_RANGE;
    *limit = end;
    return ZGLBPACK_OK;
}

static int prepare(const uint8_t *bin, size_t bin_len, const zglbpack_view *v,
                   const zglbpack_accessor *a, uint64_t *base, uint64_t *stride, uint32_t *elem)
{
    uint32_t cs = 0;
    uint32_t el = 0;
    uint64_t b = 0;
    uint64_t st = 0;
    uint64_t limit = 0;
    uint64_t end = 0;
    int rc;
    if (!bin || !v || !a) return ZGLBPACK_ERR_ARG;
    rc = elem_of(a, &el, &cs);
    if (rc) return rc;
    rc = pick_stride(v, a, el, &st);
    if (rc) return rc;
    rc = add_ok(v->byte_offset, a->byte_offset, &b);
    if (rc) return rc;
    rc = align_ok(v, a, cs, b);
    if (rc) return rc;
    rc = view_limit(v, bin_len, &limit);
    if (rc) return rc;
    rc = span_end(b, st, a->count, el, limit, &end);
    if (rc) return rc;
    *base = b;
    *stride = st;
    *elem = el;
    return ZGLBPACK_OK;
}

static int f32_bad(const uint8_t *p)
{
    uint32_t b = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
                 ((uint32_t)p[3] << 24);
    return (b & 0x7f800000u) == 0x7f800000u;
}

static int check_finite(const uint8_t *bin, uint64_t base, uint64_t stride, uint64_t count,
                        uint32_t elem)
{
    uint64_t at = base;
    uint64_t i;
    for (i = 0; i < count; i++) {
        uint32_t o = 0;
        while (o + 4u <= elem) {
            if (f32_bad(bin + (size_t)at + o)) return ZGLBPACK_ERR_FLOAT;
            o += 4u;
        }
        if (i + 1u < count) at += stride;
    }
    return ZGLBPACK_OK;
}

static void copy_out(const uint8_t *bin, uint64_t base, uint64_t stride, uint64_t count,
                     uint32_t elem, uint8_t *dst)
{
    uint64_t at = base;
    uint64_t i;
    uint8_t *d = dst;
    for (i = 0; i < count; i++) {
        memcpy(d, bin + (size_t)at, elem);
        d += elem;
        if (i + 1u < count) at += stride;
    }
}

static int overlap(const uint8_t *a, size_t an, const uint8_t *b, size_t bn)
{
    uintptr_t as;
    uintptr_t ae;
    uintptr_t bs;
    uintptr_t be;
    if (!a || !b) return 0;
    if (an == 0 || bn == 0) return 0;
    as = (uintptr_t)a;
    bs = (uintptr_t)b;
    if (an > UINTPTR_MAX - as) return 1;
    if (bn > UINTPTR_MAX - bs) return 1;
    ae = as + an;
    be = bs + bn;
    if (as < be && bs < ae) return 1;
    return 0;
}

int zglbpack_read(const uint8_t *bin, size_t bin_len, const zglbpack_view *view,
                  const zglbpack_accessor *acc, uint8_t *dst, size_t dst_cap, bool finite)
{
    uint64_t base = 0;
    uint64_t stride = 0;
    uint64_t bytes = 0;
    uint32_t elem = 0;
    int rc;
    if (!dst) return ZGLBPACK_ERR_ARG;
    rc = prepare(bin, bin_len, view, acc, &base, &stride, &elem);
    if (rc) return rc;
    rc = mul_ok(elem, acc->count, &bytes);
    if (rc) return rc;
    if (bytes > dst_cap) return ZGLBPACK_ERR_RANGE;
    if (overlap(dst, (size_t)bytes, bin, bin_len)) return ZGLBPACK_ERR_ALIAS;
    if (finite && acc->component_type == ZGLBPACK_F32) {
        rc = check_finite(bin, base, stride, acc->count, elem);
        if (rc) return rc;
    }
    copy_out(bin, base, stride, acc->count, elem, dst);
    return ZGLBPACK_OK;
}
