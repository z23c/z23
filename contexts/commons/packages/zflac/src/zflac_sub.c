/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflac_internal.h"

#include <limits.h>

unsigned zf_ch_bps(unsigned bps, unsigned assign, unsigned ch)
{
    if (assign == ZFLAC_LEFT_SIDE && ch == 1u)
        return bps + 1u;
    if (assign == ZFLAC_RIGHT_SIDE && ch == 0u)
        return bps + 1u;
    if (assign == ZFLAC_MID_SIDE && ch == 1u)
        return bps + 1u;
    return bps;
}

static int zf_wasted_count(zf_rd *r, unsigned *wasted)
{
    unsigned z = 0;

    for (;;) {
        uint32_t bit = zf_get(r, 1);

        if (r->err)
            return r->err;
        if (bit)
            break;
        if (z >= 31u)
            return ZFLAC_ERR_SUBFRAME;
        z++;
    }
    *wasted = z + 1u;
    return ZFLAC_OK;
}

static int zf_apply_wasted(int32_t *base, uint32_t block, unsigned stride,
                           unsigned ch, unsigned wasted)
{
    uint32_t i;

    if (wasted == 0u)
        return ZFLAC_OK;
    if (wasted >= 31u)
        return ZFLAC_ERR_OVERFLOW;
    for (i = 0; i < block; i++) {
        int64_t v = base[i * stride + ch];
        int64_t shifted;

        if (!zf_shl_ok(v, wasted, &shifted))
            return ZFLAC_ERR_OVERFLOW;
        if (shifted > INT32_MAX || shifted < INT32_MIN)
            return ZFLAC_ERR_OVERFLOW;
        base[i * stride + ch] = (int32_t)shifted;
    }
    return ZFLAC_OK;
}

static int zf_constant(zf_rd *r, int32_t *base, uint32_t block, unsigned width,
                       unsigned stride, unsigned ch)
{
    uint32_t i;
    int32_t s = zf_sext(zf_get(r, width), width);

    if (r->err)
        return r->err;
    for (i = 0; i < block; i++)
        base[i * stride + ch] = s;
    return ZFLAC_OK;
}

static int zf_verbatim(zf_rd *r, int32_t *base, uint32_t block, unsigned width,
                       unsigned stride, unsigned ch)
{
    uint32_t i;

    for (i = 0; i < block; i++) {
        int32_t s = zf_sext(zf_get(r, width), width);

        if (r->err)
            return r->err;
        base[i * stride + ch] = s;
    }
    return ZFLAC_OK;
}

static int zf_fixed_pred(const int32_t *base, unsigned stride, unsigned ch,
                         uint32_t i, unsigned order, int64_t *out)
{
    int64_t a, b, c, d;

    if (order == 0u) {
        *out = 0;
        return 1;
    }
    a = base[(i - 1u) * stride + ch];
    if (order == 1u) {
        *out = a;
        return 1;
    }
    b = base[(i - 2u) * stride + ch];
    if (order == 2u) {
        *out = 2 * a - b;
        return 1;
    }
    c = base[(i - 3u) * stride + ch];
    if (order == 3u) {
        *out = 3 * a - 3 * b + c;
        return 1;
    }
    if (order != 4u)
        return 0;
    d = base[(i - 4u) * stride + ch];
    *out = 4 * a - 6 * b + 4 * c - d;
    return 1;
}

static int zf_fixed_restore(int32_t *base, uint32_t block, unsigned stride,
                            unsigned ch, unsigned order)
{
    uint32_t i;

    for (i = order; i < block; i++) {
        int64_t pred, sum;
        int32_t resid = base[i * stride + ch];

        if (!zf_fixed_pred(base, stride, ch, i, order, &pred))
            return ZFLAC_ERR_ORDER;
        if (!zf_i64_add(pred, resid, &sum))
            return ZFLAC_ERR_OVERFLOW;
        if (sum > INT32_MAX || sum < INT32_MIN)
            return ZFLAC_ERR_OVERFLOW;
        base[i * stride + ch] = (int32_t)sum;
    }
    return ZFLAC_OK;
}

static int zf_fixed(zf_rd *r, int32_t *base, uint32_t block, unsigned width,
                    unsigned stride, unsigned ch, unsigned order)
{
    uint32_t i;
    int st;

    if (order > 4u || order > block)
        return ZFLAC_ERR_ORDER;
    for (i = 0; i < order; i++) {
        int32_t s = zf_sext(zf_get(r, width), width);

        if (r->err)
            return r->err;
        base[i * stride + ch] = s;
    }
    st = zf_residuals(r, base, block, order, stride, ch);
    if (st)
        return st;
    return zf_fixed_restore(base, block, stride, ch, order);
}

static int zf_lpc_dot(const int32_t *base, unsigned stride, unsigned ch,
                      uint32_t i, const int32_t *coeff, unsigned order, int64_t *acc)
{
    unsigned j;

    *acc = 0;
    for (j = 0; j < order; j++) {
        int32_t s = base[(i - 1u - j) * stride + ch];
        int64_t prod = (int64_t)coeff[j] * (int64_t)s;

        if (!zf_i64_add(*acc, prod, acc))
            return ZFLAC_ERR_OVERFLOW;
    }
    return ZFLAC_OK;
}

static int zf_qlp_shift(int64_t acc, int shift, int64_t *out)
{
    unsigned n;

    if (shift >= 0) {
        if ((unsigned)shift >= 63u)
            return 0;
        *out = zf_asr(acc, (unsigned)shift);
        return 1;
    }
    n = (unsigned)(-shift);
    return zf_shl_ok(acc, n, out);
}

static int zf_lpc_restore(int32_t *base, uint32_t block, unsigned stride,
                          unsigned ch, unsigned order, const int32_t *coeff,
                          int shift)
{
    uint32_t i;

    for (i = order; i < block; i++) {
        int64_t acc, pred, sum;
        int32_t resid = base[i * stride + ch];

        if (zf_lpc_dot(base, stride, ch, i, coeff, order, &acc))
            return ZFLAC_ERR_OVERFLOW;
        if (!zf_qlp_shift(acc, shift, &pred))
            return ZFLAC_ERR_OVERFLOW;
        if (!zf_i64_add(pred, resid, &sum))
            return ZFLAC_ERR_OVERFLOW;
        if (sum > INT32_MAX || sum < INT32_MIN)
            return ZFLAC_ERR_OVERFLOW;
        base[i * stride + ch] = (int32_t)sum;
    }
    return ZFLAC_OK;
}

static int zf_lpc_coeffs(zf_rd *r, unsigned order, int32_t *coeff, int *shift)
{
    unsigned prec = zf_get(r, 4);
    unsigned j;
    int32_t sh;

    if (r->err)
        return r->err;
    if (prec == 15u)
        return ZFLAC_ERR_ORDER;
    prec += 1u;
    sh = zf_sext(zf_get(r, 5), 5);
    if (r->err)
        return r->err;
    for (j = 0; j < order; j++) {
        coeff[j] = zf_sext(zf_get(r, prec), prec);
        if (r->err)
            return r->err;
    }
    *shift = (int)sh;
    return ZFLAC_OK;
}

static int zf_lpc(zf_rd *r, int32_t *base, uint32_t block, unsigned width,
                  unsigned stride, unsigned ch, unsigned order)
{
    int32_t coeff[ZFLAC_MAX_ORDER];
    uint32_t i;
    int shift = 0;
    int st;

    if (order < 1u || order > ZFLAC_MAX_ORDER || order > block)
        return ZFLAC_ERR_ORDER;
    for (i = 0; i < order; i++) {
        int32_t s = zf_sext(zf_get(r, width), width);

        if (r->err)
            return r->err;
        base[i * stride + ch] = s;
    }
    st = zf_lpc_coeffs(r, order, coeff, &shift);
    if (st)
        return st;
    st = zf_residuals(r, base, block, order, stride, ch);
    if (st)
        return st;
    return zf_lpc_restore(base, block, stride, ch, order, coeff, shift);
}

static int zf_sub_body(zf_rd *r, int32_t *base, uint32_t block, unsigned width,
                       unsigned stride, unsigned ch, unsigned type)
{
    if (type == 0u)
        return zf_constant(r, base, block, width, stride, ch);
    if (type == 1u)
        return zf_verbatim(r, base, block, width, stride, ch);
    if (type >= 8u && type <= 12u)
        return zf_fixed(r, base, block, width, stride, ch, type - 8u);
    if ((type & 0x20u) != 0u)
        return zf_lpc(r, base, block, width, stride, ch, (type & 0x1fu) + 1u);
    return ZFLAC_ERR_ORDER;
}

static int zf_sub_open(zf_rd *r, unsigned bps, unsigned *width,
                       unsigned *wasted, unsigned *type)
{
    unsigned pad, flag;
    int st;

    if (bps == 0u || bps > 32u)
        return ZFLAC_ERR_HEADER;
    pad = zf_get(r, 1);
    *type = zf_get(r, 6);
    flag = zf_get(r, 1);
    if (r->err)
        return r->err;
    if (pad)
        return ZFLAC_ERR_SUBFRAME;
    *wasted = 0;
    *width = bps;
    if (!flag)
        return ZFLAC_OK;
    st = zf_wasted_count(r, wasted);
    if (st)
        return st;
    if (*wasted >= bps)
        return ZFLAC_ERR_SUBFRAME;
    *width = bps - *wasted;
    return ZFLAC_OK;
}

int zf_subframe(zf_rd *r, int32_t *base, uint32_t block, unsigned bps,
                unsigned stride, unsigned ch)
{
    unsigned width = 0;
    unsigned wasted = 0;
    unsigned type = 0;
    int st = zf_sub_open(r, bps, &width, &wasted, &type);

    if (st)
        return st;
    st = zf_sub_body(r, base, block, width, stride, ch, type);
    if (st)
        return st;
    return zf_apply_wasted(base, block, stride, ch, wasted);
}
