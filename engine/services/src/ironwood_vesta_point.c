/* purpose: Pure C23 Vesta curve operations and parallel signed-digit Pippenger MSM. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_vesta_point.h"
#include "ironwood_field_accel.h"
#include "ironwood_parallel.h"
#include "base/safe_alloc.h"
#include <stdlib.h>
#include <string.h>

/* 1 in Mont(Fq) = 2^256 mod q. */
static const struct pallas_fq k_fq_mont_one = {{
    UINT64_C(0x5b2b3e9cfffffffd), UINT64_C(0x992c350be3420567),
    UINT64_C(0xffffffffffffffff), UINT64_C(0x3fffffffffffffff)
}};

/* ---- Montgomery-form Vesta curve operations ---- */

void vesta_affine_to_m(struct vesta_affine_m *out, const struct vesta_affine *a)
{
    iw_accel_init();
    if (a->infinity) {
        memset(out, 0, sizeof *out);
        out->infinity = true;
        return;
    }
    iw_fq_to_mont(&out->x, &a->x);
    iw_fq_to_mont(&out->y, &a->y);
    out->infinity = false;
}

void vesta_point_m_from_affine(struct vesta_point_m *out, const struct vesta_affine_m *a)
{
    if (a->infinity) {
        memset(out, 0, sizeof *out);
        return;
    }
    out->x = a->x;
    out->y = a->y;
    out->z = k_fq_mont_one;
}

void vesta_point_m_to_canonical(struct vesta_point *out, const struct vesta_point_m *p)
{
    if (vesta_point_m_is_identity(p)) {
        memset(out, 0, sizeof *out);
        return;
    }
    iw_fq_from_mont(&out->x, &p->x);
    iw_fq_from_mont(&out->y, &p->y);
    iw_fq_from_mont(&out->z, &p->z);
}

void vesta_point_m_double(struct vesta_point_m *out, const struct vesta_point_m *a)
{
    if (vesta_point_m_is_identity(a) || iw_fq_is_zero_fast(&a->y)) {
        memset(out, 0, sizeof *out);
        return;
    }
    struct pallas_fq x2, y2, y4, s, m, x3, y3, z3, t;
    iw_fq_m_mul(&x2, &a->x, &a->x);
    iw_fq_m_mul(&y2, &a->y, &a->y);
    iw_fq_m_mul(&y4, &y2, &y2);
    iw_fq_m_add(&t, &a->x, &y2);
    iw_fq_m_mul(&t, &t, &t);
    iw_fq_m_sub(&t, &t, &x2);
    iw_fq_m_sub(&t, &t, &y4);
    iw_fq_m_add(&s, &t, &t);
    iw_fq_m_add(&m, &x2, &x2);
    iw_fq_m_add(&m, &m, &x2);
    iw_fq_m_mul(&x3, &m, &m);
    iw_fq_m_sub(&x3, &x3, &s);
    iw_fq_m_sub(&x3, &x3, &s);
    iw_fq_m_sub(&t, &s, &x3);
    iw_fq_m_mul(&y3, &m, &t);
    iw_fq_m_add(&t, &y4, &y4);
    iw_fq_m_add(&t, &t, &t);
    iw_fq_m_add(&t, &t, &t);
    iw_fq_m_sub(&y3, &y3, &t);
    iw_fq_m_mul(&z3, &a->y, &a->z);
    iw_fq_m_add(&z3, &z3, &z3);
    out->x = x3; out->y = y3; out->z = z3;
}

void vesta_point_m_add(struct vesta_point_m *out, const struct vesta_point_m *a,
                       const struct vesta_point_m *b)
{
    if (vesta_point_m_is_identity(a)) { *out = *b; return; }
    if (vesta_point_m_is_identity(b)) { *out = *a; return; }
    struct pallas_fq z1z1, z2z2, u1, u2, s1, s2, h, i, j, r, v, x3, y3, z3, t;
    iw_fq_m_mul(&z1z1, &a->z, &a->z);
    iw_fq_m_mul(&z2z2, &b->z, &b->z);
    iw_fq_m_mul(&u1, &a->x, &z2z2);
    iw_fq_m_mul(&u2, &b->x, &z1z1);
    iw_fq_m_mul(&t, &b->z, &z2z2);
    iw_fq_m_mul(&s1, &a->y, &t);
    iw_fq_m_mul(&t, &a->z, &z1z1);
    iw_fq_m_mul(&s2, &b->y, &t);
    iw_fq_m_sub(&h, &u2, &u1);
    iw_fq_m_sub(&r, &s2, &s1);
    if (iw_fq_is_zero_fast(&h)) {
        if (iw_fq_is_zero_fast(&r)) vesta_point_m_double(out, a);
        else memset(out, 0, sizeof *out);
        return;
    }
    iw_fq_m_add(&i, &h, &h);
    iw_fq_m_mul(&i, &i, &i);
    iw_fq_m_mul(&j, &h, &i);
    iw_fq_m_add(&r, &r, &r);
    iw_fq_m_mul(&v, &u1, &i);
    iw_fq_m_mul(&x3, &r, &r);
    iw_fq_m_sub(&x3, &x3, &j);
    iw_fq_m_sub(&x3, &x3, &v);
    iw_fq_m_sub(&x3, &x3, &v);
    iw_fq_m_sub(&t, &v, &x3);
    iw_fq_m_mul(&y3, &r, &t);
    iw_fq_m_mul(&t, &s1, &j);
    iw_fq_m_add(&t, &t, &t);
    iw_fq_m_sub(&y3, &y3, &t);
    iw_fq_m_add(&t, &a->z, &b->z);
    iw_fq_m_mul(&t, &t, &t);
    iw_fq_m_sub(&t, &t, &z1z1);
    iw_fq_m_sub(&t, &t, &z2z2);
    iw_fq_m_mul(&z3, &t, &h);
    out->x = x3; out->y = y3; out->z = z3;
}

void vesta_point_m_add_mixed(struct vesta_point_m *out, const struct vesta_point_m *a,
                             const struct vesta_affine_m *b)
{
    if (b->infinity) { *out = *a; return; }
    if (vesta_point_m_is_identity(a)) { vesta_point_m_from_affine(out, b); return; }
    struct pallas_fq z1z1, u2, s2, h, hh, i, j, r, v, x3, y3, z3, t;
    iw_fq_m_mul(&z1z1, &a->z, &a->z);
    iw_fq_m_mul(&u2, &b->x, &z1z1);
    iw_fq_m_mul(&t, &a->z, &z1z1);
    iw_fq_m_mul(&s2, &b->y, &t);
    iw_fq_m_sub(&h, &u2, &a->x);
    iw_fq_m_sub(&r, &s2, &a->y);
    if (iw_fq_is_zero_fast(&h)) {
        if (iw_fq_is_zero_fast(&r)) vesta_point_m_double(out, a);
        else memset(out, 0, sizeof *out);
        return;
    }
    iw_fq_m_mul(&hh, &h, &h);
    iw_fq_m_add(&i, &hh, &hh);
    iw_fq_m_add(&i, &i, &i);
    iw_fq_m_mul(&j, &h, &i);
    iw_fq_m_add(&r, &r, &r);
    iw_fq_m_mul(&v, &a->x, &i);
    iw_fq_m_mul(&x3, &r, &r);
    iw_fq_m_sub(&x3, &x3, &j);
    iw_fq_m_sub(&x3, &x3, &v);
    iw_fq_m_sub(&x3, &x3, &v);
    iw_fq_m_sub(&t, &v, &x3);
    iw_fq_m_mul(&y3, &r, &t);
    iw_fq_m_mul(&t, &a->y, &j);
    iw_fq_m_add(&t, &t, &t);
    iw_fq_m_sub(&y3, &y3, &t);
    iw_fq_m_add(&t, &a->z, &h);
    iw_fq_m_mul(&t, &t, &t);
    iw_fq_m_sub(&t, &t, &z1z1);
    iw_fq_m_sub(&z3, &t, &hh);
    out->x = x3; out->y = y3; out->z = z3;
}

static void wnaf_k_add(uint64_t k[5], uint64_t add)
{
    for (int w = 0; w < 5 && add != 0u; ++w) {
        uint64_t prev = k[w];
        k[w] += add;
        add = (k[w] < prev) ? 1u : 0u;
    }
}

static void wnaf_k_sub(uint64_t k[5], uint64_t sub)
{
    for (int w = 0; w < 5 && sub != 0u; ++w) {
        uint64_t prev = k[w];
        k[w] -= sub;
        sub = (prev < sub) ? 1u : 0u;
    }
}

static int wnaf_encode_5bit(const struct pallas_fp *scalar, int8_t naf[257])
{
    uint64_t k[5] = { scalar->limb[0], scalar->limb[1], scalar->limb[2], scalar->limb[3], 0u };
    int len = 0;
    while ((k[0] | k[1] | k[2] | k[3] | k[4]) != 0u) {
        int d = 0;
        if (k[0] & 1u) {
            d = (int)(k[0] & 31u);
            if (d >= 16) {
                d -= 32;
                wnaf_k_add(k, (uint64_t)(-d));
            } else {
                wnaf_k_sub(k, (uint64_t)d);
            }
        }
        naf[len++] = (int8_t)d;
        for (int w = 0; w < 4; ++w) k[w] = (k[w] >> 1) | (k[w + 1] << 63);
        k[4] >>= 1;
    }
    return len;
}

/* 5-bit signed wNAF scalar multiplication (odd multiples 1P..15P): ~2.6x fewer additions. */
void vesta_point_m_mul_wnaf(struct vesta_point_m *out, const struct vesta_affine_m *base,
                            const struct pallas_fp *scalar)
{
    if (base->infinity ||
        (scalar->limb[0] | scalar->limb[1] | scalar->limb[2] | scalar->limb[3]) == 0u) {
        memset(out, 0, sizeof *out);
        return;
    }
    int8_t naf[257];
    int len = wnaf_encode_5bit(scalar, naf);

    struct vesta_point_m tbl[8], p2;
    vesta_point_m_from_affine(&tbl[0], base);
    vesta_point_m_double(&p2, &tbl[0]);
    for (int i = 1; i < 8; ++i)
        vesta_point_m_add(&tbl[i], &tbl[i - 1], &p2);

    struct vesta_point_m acc;
    memset(&acc, 0, sizeof acc);
    for (int j = len - 1; j >= 0; --j) {
        vesta_point_m_double(&acc, &acc);
        int d = naf[j];
        if (d > 0) {
            vesta_point_m_add(&acc, &acc, &tbl[(d - 1) >> 1]);
        } else if (d < 0) {
            struct vesta_point_m neg_p = tbl[((-d) - 1) >> 1];
            iw_fq_m_neg(&neg_p.y, &neg_p.y);
            vesta_point_m_add(&acc, &acc, &neg_p);
        }
    }
    *out = acc;
}

struct zcl_result vesta_point_m_encode_pair(const struct vesta_point_m *p,
                                            uint8_t out_wire[32],
                                            uint8_t out_affine[64])
{
    if (!p || !out_wire || !out_affine)
        return ZCL_ERR(-1, "vesta_point_m_encode_pair: null argument");
    if (vesta_point_m_is_identity(p)) {
        memset(out_wire, 0, 32);
        memset(out_affine, 0, 64);
        return ZCL_OK;
    }
    struct pallas_fq zi, z2, z3, xm, ym, xc, yc;
    struct zcl_result r = iw_fq_m_invert(&zi, &p->z);
    if (!r.ok) return r;
    iw_fq_m_mul(&z2, &zi, &zi);
    iw_fq_m_mul(&z3, &z2, &zi);
    iw_fq_m_mul(&xm, &p->x, &z2);
    iw_fq_m_mul(&ym, &p->y, &z3);
    iw_fq_from_mont(&xc, &xm);
    iw_fq_from_mont(&yc, &ym);
    pallas_fq_write(out_affine, &xc);
    pallas_fq_write(out_affine + 32, &yc);
    memcpy(out_wire, out_affine, 32);
    out_wire[31] |= (uint8_t)((out_affine[32] & 1u) << 7);
    return ZCL_OK;
}

/* ---- Canonical-coordinate public Vesta API (compatibility wrappers) ---- */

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

static void canonical_to_m(struct vesta_point_m *out, const struct vesta_point *p)
{
    iw_accel_init();
    if (vesta_point_is_identity(p)) { memset(out, 0, sizeof *out); return; }
    iw_fq_to_mont(&out->x, &p->x);
    iw_fq_to_mont(&out->y, &p->y);
    iw_fq_to_mont(&out->z, &p->z);
}

void vesta_point_double(struct vesta_point *out, const struct vesta_point *a)
{
    struct vesta_point_m am, rm;
    canonical_to_m(&am, a);
    vesta_point_m_double(&rm, &am);
    vesta_point_m_to_canonical(out, &rm);
}

void vesta_point_add(struct vesta_point *out, const struct vesta_point *a,
                     const struct vesta_point *b)
{
    struct vesta_point_m am, bm, rm;
    canonical_to_m(&am, a);
    canonical_to_m(&bm, b);
    vesta_point_m_add(&rm, &am, &bm);
    vesta_point_m_to_canonical(out, &rm);
}

void vesta_point_add_mixed(struct vesta_point *out, const struct vesta_point *a,
                           const struct vesta_affine *b)
{
    struct vesta_point_m am, rm;
    struct vesta_affine_m bm;
    canonical_to_m(&am, a);
    vesta_affine_to_m(&bm, b);
    vesta_point_m_add_mixed(&rm, &am, &bm);
    vesta_point_m_to_canonical(out, &rm);
}

void vesta_point_mul(struct vesta_point *out, const struct vesta_point *base,
                     const struct pallas_fp *scalar)
{
    struct vesta_affine aff;
    if (!vesta_point_to_affine(base, &aff).ok) { vesta_point_identity(out); return; }
    struct vesta_affine_m am;
    struct vesta_point_m rm;
    vesta_affine_to_m(&am, &aff);
    vesta_point_m_mul_wnaf(&rm, &am, scalar);
    vesta_point_m_to_canonical(out, &rm);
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
    struct vesta_point_m pm;
    canonical_to_m(&pm, p);
    struct pallas_fq inv, z2, z3, xm, ym;
    struct zcl_result r = iw_fq_m_invert(&inv, &pm.z);
    if (!r.ok) return r;
    iw_fq_m_mul(&z2, &inv, &inv);
    iw_fq_m_mul(&z3, &z2, &inv);
    iw_fq_m_mul(&xm, &pm.x, &z2);
    iw_fq_m_mul(&ym, &pm.y, &z3);
    iw_fq_from_mont(&out->x, &xm);
    iw_fq_from_mont(&out->y, &ym);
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

/* ---- Signed-digit (Booth) 8-bit Parallel Pippenger MSM ---- */

struct msm_par_ctx {
    const struct vesta_affine_m *bases;
    const int8_t *digits; /* [32][n] transposed by window for sequential cache reads */
    size_t n;
    struct vesta_point_m win_sums[32];
};

static void msm_signed_window_sum(const struct vesta_affine_m *bases,
                                  const int8_t *w_digits, size_t n,
                                  struct vesta_point_m buckets[129],
                                  struct vesta_point_m *win_sum)
{
    memset(buckets, 0, 129u * sizeof *buckets);
    for (size_t i = 0; i < n; ++i) {
        int d = w_digits[i];
        if (d == 0 || bases[i].infinity) continue;
        if (d > 0) {
            vesta_point_m_add_mixed(&buckets[d], &buckets[d], &bases[i]);
        } else {
            struct vesta_affine_m neg_b = bases[i];
            iw_fq_m_neg(&neg_b.y, &neg_b.y);
            vesta_point_m_add_mixed(&buckets[-d], &buckets[-d], &neg_b);
        }
    }
    struct vesta_point_m running, total;
    memset(&running, 0, sizeof running);
    memset(&total, 0, sizeof total);
    for (int b = 128; b >= 1; --b) {
        if (!vesta_point_m_is_identity(&buckets[b]))
            vesta_point_m_add(&running, &running, &buckets[b]);
        vesta_point_m_add(&total, &total, &running);
    }
    *win_sum = total;
}

static void msm_windows_worker(void *arg, size_t lo, size_t hi, unsigned tid)
{
    (void)tid;
    struct msm_par_ctx *ctx = arg;
    struct vesta_point_m buckets[129]; /* 12.4 KiB: stays resident in L1 cache */
    for (size_t w = lo; w < hi; ++w) {
        msm_signed_window_sum(ctx->bases, ctx->digits + w * ctx->n, ctx->n,
                              buckets, &ctx->win_sums[w]);
    }
}

struct zcl_result vesta_msm_pippenger_m(const struct vesta_affine_m *bases,
                                        const struct pallas_fp *scalars,
                                        size_t n,
                                        bool parallel,
                                        struct vesta_point_m *out)
{
    if (!out || (n > 0 && (!bases || !scalars)))
        return ZCL_ERR(-1, "vesta_msm_pippenger_m: null argument");
    iw_accel_init();
    memset(out, 0, sizeof *out);
    if (n == 0) return ZCL_OK;

    int8_t *digits = zcl_calloc(n, 32u * sizeof *digits, "vesta_msm_digits");
    if (!digits) return ZCL_ERR(-1, "vesta_msm_pippenger_m: out of memory");

    /* Signed-digit Booth recoding: s = sum_{w=0}^{31} d_w * 256^w, d_w in [-128, 127].
     * Because s < p < 2^254.01, byte 31 <= 64 so carry out of window 31 is always 0. */
    for (size_t i = 0; i < n; ++i) {
        int carry = 0;
        for (size_t w = 0; w < 32u; ++w) {
            unsigned byte = (unsigned)((scalars[i].limb[w >> 3] >> ((w & 7u) * 8u)) & 0xffu);
            int v = (int)byte + carry;
            if (v >= 128) {
                digits[w * n + i] = (int8_t)(v - 256);
                carry = 1;
            } else {
                digits[w * n + i] = (int8_t)v;
                carry = 0;
            }
        }
    }

    struct msm_par_ctx ctx = { .bases = bases, .digits = digits, .n = n };
    if (parallel && n >= 64u) {
        ironwood_parallel_for(32u, 1u, msm_windows_worker, &ctx);
    } else {
        msm_windows_worker(&ctx, 0u, 32u, 0u);
    }
    free(digits);

    struct vesta_point_m acc;
    memset(&acc, 0, sizeof acc);
    for (int w = 31; w >= 0; --w) {
        for (int d = 0; d < 8; ++d) vesta_point_m_double(&acc, &acc);
        vesta_point_m_add(&acc, &acc, &ctx.win_sums[w]);
    }
    *out = acc;
    return ZCL_OK;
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
    struct vesta_affine_m *bm = zcl_calloc(n, sizeof *bm, "vesta_msm_bases_m");
    if (!bm) return ZCL_ERR(-1, "vesta_msm_pippenger: out of memory");
    for (size_t i = 0; i < n; ++i) vesta_affine_to_m(&bm[i], &bases[i]);
    struct vesta_point_m acc_m;
    struct zcl_result r = vesta_msm_pippenger_m(bm, scalars, n, true, &acc_m);
    free(bm);
    if (r.ok) vesta_point_m_to_canonical(out, &acc_m);
    return r;
}
