/* purpose: Pure C23 Vesta curve operations and 8-bit Pippenger MSM. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_vesta_point.h"
#include "base/safe_alloc.h"
#include <stdlib.h>
#include <string.h>

void vesta_point_identity(struct vesta_point *out)
{
    memset(out, 0, sizeof *out);
}


void vesta_point_from_affine(struct vesta_point *out, const struct vesta_affine *a)
{
    if (a->infinity) { vesta_point_identity(out); return; }
    out->x = a->x;
    out->y = a->y;
    memset(&out->z, 0, sizeof out->z);
    out->z.limb[0] = 1u;
}

void vesta_point_neg(struct vesta_point *out, const struct vesta_point *a)
{
    *out = *a;
    pallas_fq_neg(&out->y, &a->y);
}

void vesta_point_double(struct vesta_point *out, const struct vesta_point *a)
{
    if (vesta_point_is_identity(a) || pallas_fq_is_zero(&a->y)) {
        vesta_point_identity(out);
        return;
    }
    struct pallas_fq x2, y2, y4, s, m, x3, y3, z3, t;
    pallas_fq_mul(&x2, &a->x, &a->x);
    pallas_fq_mul(&y2, &a->y, &a->y);
    pallas_fq_mul(&y4, &y2, &y2);
    pallas_fq_add(&t, &a->x, &y2);
    pallas_fq_mul(&t, &t, &t);
    pallas_fq_sub(&t, &t, &x2);
    pallas_fq_sub(&t, &t, &y4);
    pallas_fq_add(&s, &t, &t);
    pallas_fq_add(&m, &x2, &x2);
    pallas_fq_add(&m, &m, &x2);
    pallas_fq_mul(&x3, &m, &m);
    pallas_fq_sub(&x3, &x3, &s);
    pallas_fq_sub(&x3, &x3, &s);
    pallas_fq_sub(&t, &s, &x3);
    pallas_fq_mul(&y3, &m, &t);
    pallas_fq_add(&t, &y4, &y4);
    pallas_fq_add(&t, &t, &t);
    pallas_fq_add(&t, &t, &t);
    pallas_fq_sub(&y3, &y3, &t);
    pallas_fq_mul(&z3, &a->y, &a->z);
    pallas_fq_add(&z3, &z3, &z3);
    out->x = x3; out->y = y3; out->z = z3;
}

void vesta_point_add(struct vesta_point *out, const struct vesta_point *a,
                     const struct vesta_point *b)
{
    if (vesta_point_is_identity(a)) { *out = *b; return; }
    if (vesta_point_is_identity(b)) { *out = *a; return; }
    struct pallas_fq z1z1, z2z2, u1, u2, s1, s2, h, i, j, r, v, x3, y3, z3, t;
    pallas_fq_mul(&z1z1, &a->z, &a->z);
    pallas_fq_mul(&z2z2, &b->z, &b->z);
    pallas_fq_mul(&u1, &a->x, &z2z2);
    pallas_fq_mul(&u2, &b->x, &z1z1);
    pallas_fq_mul(&t, &b->z, &z2z2);
    pallas_fq_mul(&s1, &a->y, &t);
    pallas_fq_mul(&t, &a->z, &z1z1);
    pallas_fq_mul(&s2, &b->y, &t);
    pallas_fq_sub(&h, &u2, &u1);
    pallas_fq_sub(&r, &s2, &s1);
    if (pallas_fq_is_zero(&h)) {
        if (pallas_fq_is_zero(&r)) vesta_point_double(out, a);
        else vesta_point_identity(out);
        return;
    }
    pallas_fq_add(&i, &h, &h);
    pallas_fq_mul(&i, &i, &i);
    pallas_fq_mul(&j, &h, &i);
    pallas_fq_add(&r, &r, &r);
    pallas_fq_mul(&v, &u1, &i);
    pallas_fq_mul(&x3, &r, &r);
    pallas_fq_sub(&x3, &x3, &j);
    pallas_fq_sub(&x3, &x3, &v);
    pallas_fq_sub(&x3, &x3, &v);
    pallas_fq_sub(&t, &v, &x3);
    pallas_fq_mul(&y3, &r, &t);
    pallas_fq_mul(&t, &s1, &j);
    pallas_fq_add(&t, &t, &t);
    pallas_fq_sub(&y3, &y3, &t);
    pallas_fq_add(&t, &a->z, &b->z);
    pallas_fq_mul(&t, &t, &t);
    pallas_fq_sub(&t, &t, &z1z1);
    pallas_fq_sub(&t, &t, &z2z2);
    pallas_fq_mul(&z3, &t, &h);
    out->x = x3; out->y = y3; out->z = z3;
}

void vesta_point_add_mixed(struct vesta_point *out, const struct vesta_point *a,
                           const struct vesta_affine *b)
{
    if (b->infinity) { *out = *a; return; }
    if (vesta_point_is_identity(a)) { vesta_point_from_affine(out, b); return; }
    struct pallas_fq z1z1, u2, s2, h, hh, i, j, r, v, x3, y3, z3, t;
    pallas_fq_mul(&z1z1, &a->z, &a->z);
    pallas_fq_mul(&u2, &b->x, &z1z1);
    pallas_fq_mul(&t, &a->z, &z1z1);
    pallas_fq_mul(&s2, &b->y, &t);
    pallas_fq_sub(&h, &u2, &a->x);
    pallas_fq_sub(&r, &s2, &a->y);
    if (pallas_fq_is_zero(&h)) {
        if (pallas_fq_is_zero(&r)) vesta_point_double(out, a);
        else vesta_point_identity(out);
        return;
    }
    pallas_fq_mul(&hh, &h, &h);
    pallas_fq_add(&i, &hh, &hh);
    pallas_fq_add(&i, &i, &i);
    pallas_fq_mul(&j, &h, &i);
    pallas_fq_add(&r, &r, &r);
    pallas_fq_mul(&v, &a->x, &i);
    pallas_fq_mul(&x3, &r, &r);
    pallas_fq_sub(&x3, &x3, &j);
    pallas_fq_sub(&x3, &x3, &v);
    pallas_fq_sub(&x3, &x3, &v);
    pallas_fq_sub(&t, &v, &x3);
    pallas_fq_mul(&y3, &r, &t);
    pallas_fq_mul(&t, &a->y, &j);
    pallas_fq_add(&t, &t, &t);
    pallas_fq_sub(&y3, &y3, &t);
    pallas_fq_add(&t, &a->z, &h);
    pallas_fq_mul(&t, &t, &t);
    pallas_fq_sub(&t, &t, &z1z1);
    pallas_fq_sub(&z3, &t, &hh);
    out->x = x3; out->y = y3; out->z = z3;
}

void vesta_point_mul(struct vesta_point *out, const struct vesta_point *base,
                     const struct pallas_fp *scalar)
{
    struct vesta_point acc, cur = *base;
    vesta_point_identity(&acc);
    for (int w = 0; w < 4; ++w) {
        uint64_t bits = scalar->limb[w];
        for (int b = 0; b < 64; ++b) {
            if ((bits >> b) & 1u) vesta_point_add(&acc, &acc, &cur);
            vesta_point_double(&cur, &cur);
        }
    }
    *out = acc;
}

struct zcl_result vesta_point_decode(const uint8_t enc[32], struct vesta_affine *out)
{
    if (!enc || !out) return ZCL_ERR(-1, "vesta_point_decode: null argument");
    uint8_t acc = 0;
    for (size_t i = 0; i < 32; ++i) acc |= enc[i];
    if (acc == 0) {
        memset(out, 0, sizeof *out);
        out->infinity = true;
        return ZCL_OK;
    }
    uint8_t xbytes[32];
    memcpy(xbytes, enc, 32);
    uint8_t y_sign = (uint8_t)((xbytes[31] >> 7) & 1u);
    xbytes[31] &= 0x7fu;
    struct pallas_fq x, x2, x3, rhs, y, five = {{5, 0, 0, 0}};
    struct zcl_result r = pallas_fq_read(&x, xbytes);
    if (!r.ok) return r;
    pallas_fq_mul(&x2, &x, &x);
    pallas_fq_mul(&x3, &x2, &x);
    pallas_fq_add(&rhs, &x3, &five);
    if (!pallas_fq_sqrt(&y, &rhs).ok)
        return ZCL_ERR(-1, "vesta_point_decode: point not on Vesta curve");
    uint8_t ybytes[32];
    pallas_fq_write(ybytes, &y);
    if ((ybytes[0] & 1u) != y_sign) pallas_fq_neg(&y, &y);
    if (pallas_fq_is_zero(&y) && y_sign != 0)
        return ZCL_ERR(-1, "vesta_point_decode: non-canonical zero y sign");
    out->x = x;
    out->y = y;
    out->infinity = false;
    return ZCL_OK;
}

struct zcl_result vesta_point_to_affine(const struct vesta_point *p, struct vesta_affine *out)
{
    if (!p || !out) return ZCL_ERR(-1, "vesta_point_to_affine: null argument");
    if (vesta_point_is_identity(p)) {
        memset(out, 0, sizeof *out);
        out->infinity = true;
        return ZCL_OK;
    }
    struct pallas_fq inv, z2, z3;
    struct zcl_result r = pallas_fq_invert(&inv, &p->z);
    if (!r.ok) return r;
    pallas_fq_mul(&z2, &inv, &inv);
    pallas_fq_mul(&z3, &z2, &inv);
    pallas_fq_mul(&out->x, &p->x, &z2);
    pallas_fq_mul(&out->y, &p->y, &z3);
    out->infinity = false;
    return ZCL_OK;
}

struct zcl_result vesta_point_encode(const struct vesta_point *p, uint8_t out[32])
{
    if (!p || !out) return ZCL_ERR(-1, "vesta_point_encode: null argument");
    struct vesta_affine aff;
    struct zcl_result r = vesta_point_to_affine(p, &aff);
    if (!r.ok) return r;
    if (aff.infinity) { memset(out, 0, 32); return ZCL_OK; }
    uint8_t ybytes[32];
    pallas_fq_write(out, &aff.x);
    pallas_fq_write(ybytes, &aff.y);
    out[31] |= (uint8_t)((ybytes[0] & 1u) << 7);
    return ZCL_OK;
}

static void msm_window_sum(const struct vesta_affine *bases,
                           const struct pallas_fp *scalars, size_t n,
                           unsigned byte_idx, struct vesta_point buckets[256],
                           struct vesta_point *win_sum)
{
    memset(buckets, 0, 256 * sizeof *buckets);
    unsigned limb_idx = byte_idx >> 3;
    unsigned shift = (byte_idx & 7u) * 8u;
    for (size_t i = 0; i < n; ++i) {
        if (bases[i].infinity) continue;
        unsigned b = (unsigned)((scalars[i].limb[limb_idx] >> shift) & 0xffu);
        if (b != 0) vesta_point_add_mixed(&buckets[b], &buckets[b], &bases[i]);
    }
    struct vesta_point running, total;
    vesta_point_identity(&running);
    vesta_point_identity(&total);
    for (int b = 255; b >= 1; --b) {
        if (!vesta_point_is_identity(&buckets[b]))
            vesta_point_add(&running, &running, &buckets[b]);
        vesta_point_add(&total, &total, &running);
    }
    *win_sum = total;
}

struct zcl_result vesta_msm_pippenger(const struct vesta_affine *bases,
                                      const struct pallas_fp *scalars,
                                      size_t n,
                                      struct vesta_point *out)
{
    if (!out || (n > 0 && (!bases || !scalars)))
        return ZCL_ERR(-1, "vesta_msm_pippenger: null argument");
    vesta_point_identity(out);
    if (n == 0) return ZCL_OK;
    struct vesta_point *buckets = zcl_calloc(256, sizeof *buckets, "vesta_msm_buckets");
    if (!buckets) return ZCL_ERR(-1, "vesta_msm_pippenger: out of memory");
    struct vesta_point acc;
    vesta_point_identity(&acc);
    for (int w = 31; w >= 0; --w) {
        for (int d = 0; d < 8; ++d) vesta_point_double(&acc, &acc);
        struct vesta_point wsum;
        msm_window_sum(bases, scalars, n, (unsigned)w, buckets, &wsum);
        vesta_point_add(&acc, &acc, &wsum);
    }
    free(buckets);
    *out = acc;
    return ZCL_OK;
}
