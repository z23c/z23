/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflac_internal.h"

#include <limits.h>

static int zf_rice_fold(uint64_t u, int32_t *out)
{
    if (u & 1ull) {
        uint64_t mag = (u >> 1) + 1ull;

        if (mag > 2147483648ull)
            return 0;
        if (mag == 2147483648ull)
            *out = INT32_MIN;
        else
            *out = -(int32_t)mag;
        return 1;
    }
    if ((u >> 1) > 2147483647ull)
        return 0;
    *out = (int32_t)(u >> 1);
    return 1;
}

static int zf_rice(zf_rd *r, unsigned param, int32_t *out)
{
    uint32_t q = 0;
    uint32_t rem;
    uint64_t u;

    if (param > 31u) {
        r->err = ZFLAC_ERR_RESIDUAL;
        return 0;
    }
    for (;;) {
        uint32_t bit = zf_get(r, 1);

        if (r->err)
            return 0;
        if (bit)
            break;
        if (q == 0xffffffffu) {
            r->err = ZFLAC_ERR_OVERFLOW;
            return 0;
        }
        q++;
    }
    rem = 0;
    if (param)
        rem = zf_get(r, param);
    if (r->err)
        return 0;
    u = ((uint64_t)q << param) | rem;
    if (!zf_rice_fold(u, out)) {
        r->err = ZFLAC_ERR_OVERFLOW;
        return 0;
    }
    return 1;
}

static int zf_raw_part(zf_rd *r, int32_t *base, uint32_t index, uint32_t count,
                       unsigned stride, unsigned ch, unsigned width)
{
    uint32_t n;

    if (width > 32u)
        return ZFLAC_ERR_RESIDUAL;
    for (n = 0; n < count; n++) {
        int32_t s = 0;

        if (width) {
            uint32_t u = zf_get(r, width);

            if (r->err)
                return r->err;
            s = zf_sext(u, width);
        }
        base[(index + n) * stride + ch] = s;
    }
    return ZFLAC_OK;
}

static int zf_rice_part(zf_rd *r, int32_t *base, uint32_t index, uint32_t count,
                        unsigned stride, unsigned ch, unsigned param)
{
    uint32_t n;

    for (n = 0; n < count; n++) {
        int32_t s;

        if (!zf_rice(r, param, &s))
            return r->err ? r->err : ZFLAC_ERR_RESIDUAL;
        base[(index + n) * stride + ch] = s;
    }
    return ZFLAC_OK;
}

static int zf_part(zf_rd *r, int32_t *base, uint32_t index, uint32_t count,
                   unsigned stride, unsigned ch, unsigned method)
{
    unsigned bits = method ? 5u : 4u;
    unsigned escape = method ? 31u : 15u;
    unsigned param = zf_get(r, bits);

    if (r->err)
        return r->err;
    if (param == escape) {
        unsigned width = zf_get(r, 5);

        if (r->err)
            return r->err;
        return zf_raw_part(r, base, index, count, stride, ch, width);
    }
    return zf_rice_part(r, base, index, count, stride, ch, param);
}

int zf_residuals(zf_rd *r, int32_t *base, uint32_t block, unsigned pred,
                 unsigned stride, unsigned ch)
{
    unsigned method, porder, parts, psize, p;
    uint32_t at;

    if (pred > block)
        return ZFLAC_ERR_ORDER;
    method = zf_get(r, 2);
    porder = zf_get(r, 4);
    if (r->err)
        return r->err;
    if (method > 1u)
        return ZFLAC_ERR_RESIDUAL;
    if (block == 0u || (block & ((1u << porder) - 1u)) != 0u)
        return ZFLAC_ERR_RESIDUAL;
    parts = 1u << porder;
    psize = block >> porder;
    if (pred > psize)
        return ZFLAC_ERR_ORDER;
    at = pred;
    for (p = 0; p < parts; p++) {
        unsigned cnt = psize;
        int st;

        if (p == 0u)
            cnt = psize - pred;
        st = zf_part(r, base, at, cnt, stride, ch, method);
        if (st)
            return st;
        at += cnt;
    }
    return ZFLAC_OK;
}
