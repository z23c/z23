/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zanimpack_priv.h"

#include <math.h>
#include <string.h>

int zap_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t au;
    uintptr_t bu;
    if (!a || !b) return 0;
    if (an == 0 || bn == 0) return 0;
    au = (uintptr_t)a;
    bu = (uintptr_t)b;
    if (au > UINTPTR_MAX - an) return 1;
    if (bu > UINTPTR_MAX - bn) return 1;
    if (au < bu + bn && bu < au + an) return 1;
    return 0;
}

int zap_finite(double x)
{
    uint64_t u = 0;
    memcpy(&u, &x, sizeof u);
    return ((u >> 52) & 0x7ffu) != 0x7ffu;
}

int zap_wle(zap_buf *b, uint64_t u, unsigned nbytes)
{
    unsigned i;
    if (b->err) return b->err;
    if (nbytes > b->cap - b->n) {
        b->err = ZANIMPACK_ERR_SMALL;
        return b->err;
    }
    for (i = 0; i < nbytes; i++)
        b->p[b->n++] = (uint8_t)((u >> (8u * i)) & 0xffu);
    return 0;
}

int zap_rle(zap_in *in, unsigned nbytes, uint64_t *o)
{
    unsigned i;
    uint64_t u = 0;
    if (in->err) return in->err;
    if (nbytes > in->n - in->i) {
        in->err = ZANIMPACK_ERR_TRUNC;
        return in->err;
    }
    for (i = 0; i < nbytes; i++)
        u |= (uint64_t)in->p[in->i++] << (8u * i);
    *o = u;
    return 0;
}

int zap_wf64(zap_buf *b, double v)
{
    uint64_t u = 0;
    memcpy(&u, &v, sizeof u);
    return zap_wle(b, u, 8);
}

int zap_rf64(zap_in *in, double *o)
{
    uint64_t u = 0;
    int rc = zap_rle(in, 8, &u);
    if (rc) return rc;
    memcpy(o, &u, sizeof *o);
    return 0;
}

static int zap_largest(const double c[4])
{
    int idx = 0;
    int i;
    double m = fabs(c[0]);
    for (i = 1; i < 4; i++) {
        double a = fabs(c[i]);
        if (a > m) {
            m = a;
            idx = i;
        }
    }
    return idx;
}

static void zap_flip(double c[4], int idx)
{
    if (c[idx] >= 0.0) return;
    c[0] = -c[0];
    c[1] = -c[1];
    c[2] = -c[2];
    c[3] = -c[3];
}

static void zap_keep3(const double c[4], int drop, double k[3])
{
    int n = 0;
    int i;
    for (i = 0; i < 4; i++) {
        if (i == drop) continue;
        k[n++] = c[i];
    }
}

static int zap_q15(double v)
{
    volatile double lim = sqrt(0.5);
    volatile double x = v;
    volatile double ratio;
    volatile double scaled;
    volatile double nudged;
    int64_t q;
    if (x > lim) x = lim;
    if (x < -lim) x = -lim;
    ratio = x / lim;
    scaled = ratio * 16383.0;
    if (scaled >= 0.0) nudged = scaled + 0.5;
    else nudged = scaled - 0.5;
    q = (int64_t)nudged;
    if (q > 16383) q = 16383;
    if (q < -16383) q = -16383;
    return (int)q;
}

static double zap_dq15(int q)
{
    volatile double lim = sqrt(0.5);
    volatile double s = (double)q / 16383.0;
    volatile double y = s * lim;
    return y;
}

static void zap_pack6(uint8_t out[6], unsigned idx, int a, int b, int c)
{
    uint64_t w = (uint64_t)(idx & 3u);
    int i;
    w |= ((uint64_t)((unsigned)a & 0x7fffu)) << 2;
    w |= ((uint64_t)((unsigned)b & 0x7fffu)) << 17;
    w |= ((uint64_t)((unsigned)c & 0x7fffu)) << 32;
    for (i = 0; i < 6; i++)
        out[i] = (uint8_t)((w >> (unsigned)(8 * i)) & 0xffu);
}

static int zap_near_unit(const zanimpack_quat *q)
{
    volatile double s = q->x * q->x;
    volatile double s1 = s + q->y * q->y;
    volatile double s2 = s1 + q->z * q->z;
    volatile double s3 = s2 + q->w * q->w;
    volatile double d = s3 - 1.0;
    if (d < 0.0) d = -d;
    return d <= 1e-6;
}

static void zap_renorm(zanimpack_quat *q)
{
    volatile double s = q->x * q->x;
    volatile double s1 = s + q->y * q->y;
    volatile double s2 = s1 + q->z * q->z;
    volatile double s3 = s2 + q->w * q->w;
    double inv;
    if (!(s3 > 0.0)) return;
    inv = 1.0 / sqrt(s3);
    q->x *= inv;
    q->y *= inv;
    q->z *= inv;
    q->w *= inv;
}

static int zap_sext15(unsigned u, int *out)
{
    int v;
    u &= 0x7fffu;
    v = (int)u;
    if (u & 0x4000u) v = (int)u - 32768;
    if (v < -16383) return -1;
    if (v > 16383) return -1;
    *out = v;
    return 0;
}

static void zap_rebuild(unsigned idx, int qa, int qb, int qc, zanimpack_quat *q)
{
    double k0 = zap_dq15(qa);
    double k1 = zap_dq15(qb);
    double k2 = zap_dq15(qc);
    double o[4];
    unsigned i;
    int n = 0;
    volatile double s;
    volatile double s1;
    volatile double s2;
    for (i = 0; i < 4u; i++) {
        if (i == idx) continue;
        if (n == 0) o[i] = k0;
        else if (n == 1) o[i] = k1;
        else o[i] = k2;
        n++;
    }
    s = k0 * k0;
    s1 = s + k1 * k1;
    s2 = s1 + k2 * k2;
    o[idx] = 0.0;
    if (s2 < 1.0) o[idx] = sqrt(1.0 - s2);
    q->x = o[0];
    q->y = o[1];
    q->z = o[2];
    q->w = o[3];
    zap_renorm(q);
}

int zanimpack_quat_pack(const zanimpack_quat *q, uint8_t out[6])
{
    double c[4];
    double k[3];
    double inv;
    volatile double s, s1, s2, s3;
    int idx;
    if (!q || !out) return ZANIMPACK_ERR_NULL;
    if (zap_overlap(q, sizeof *q, out, 6)) return ZANIMPACK_ERR_ALIAS;
    if (!zap_finite(q->x) || !zap_finite(q->y)) return ZANIMPACK_ERR_RANGE;
    if (!zap_finite(q->z) || !zap_finite(q->w)) return ZANIMPACK_ERR_RANGE;
    if (!zap_near_unit(q)) return ZANIMPACK_ERR_RANGE;
    s = q->x * q->x;
    s1 = s + q->y * q->y;
    s2 = s1 + q->z * q->z;
    s3 = s2 + q->w * q->w;
    inv = 1.0 / sqrt(s3);
    c[0] = q->x * inv;
    c[1] = q->y * inv;
    c[2] = q->z * inv;
    c[3] = q->w * inv;
    idx = zap_largest(c);
    zap_flip(c, idx);
    zap_keep3(c, idx, k);
    zap_pack6(out, (unsigned)idx, zap_q15(k[0]), zap_q15(k[1]), zap_q15(k[2]));
    return ZANIMPACK_OK;
}

int zanimpack_quat_unpack(const uint8_t in[6], zanimpack_quat *q)
{
    uint64_t w = 0;
    unsigned idx;
    int a, b, c;
    int i;
    if (!in || !q) return ZANIMPACK_ERR_NULL;
    if (zap_overlap(in, 6, q, sizeof *q)) return ZANIMPACK_ERR_ALIAS;
    for (i = 0; i < 6; i++)
        w |= (uint64_t)in[i] << (unsigned)(8 * i);
    if ((w >> 47) & 1u) return ZANIMPACK_ERR_CORRUPT;
    idx = (unsigned)(w & 3u);
    if (zap_sext15((unsigned)((w >> 2) & 0x7fffu), &a)) return ZANIMPACK_ERR_CORRUPT;
    if (zap_sext15((unsigned)((w >> 17) & 0x7fffu), &b)) return ZANIMPACK_ERR_CORRUPT;
    if (zap_sext15((unsigned)((w >> 32) & 0x7fffu), &c)) return ZANIMPACK_ERR_CORRUPT;
    zap_rebuild(idx, a, b, c, q);
    return ZANIMPACK_OK;
}

int zanimpack_quat_angle_deg(const zanimpack_quat *a, const zanimpack_quat *b,
                            double *deg)
{
    double d;
    double rad;
    if (!a || !b || !deg) return ZANIMPACK_ERR_NULL;
    if (zap_overlap(a, sizeof *a, deg, sizeof *deg)) return ZANIMPACK_ERR_ALIAS;
    if (zap_overlap(b, sizeof *b, deg, sizeof *deg)) return ZANIMPACK_ERR_ALIAS;
    d = fabs(a->x * b->x + a->y * b->y + a->z * b->z + a->w * b->w);
    if (d > 1.0) d = 1.0;
    rad = 2.0 * acos(d);
    *deg = rad * (180.0 / 3.14159265358979323846);
    return ZANIMPACK_OK;
}

void zap_slerp(const zanimpack_quat *a, const zanimpack_quat *b, double t,
               zanimpack_quat *o)
{
    zanimpack_quat bb = *b;
    double dot = a->x * b->x + a->y * b->y + a->z * b->z + a->w * b->w;
    double w0, w1, theta, s;
    if (dot < 0.0) {
        bb.x = -bb.x;
        bb.y = -bb.y;
        bb.z = -bb.z;
        bb.w = -bb.w;
        dot = -dot;
    }
    if (dot > 1.0) dot = 1.0;
    if (dot > 0.9995) {
        w0 = 1.0 - t;
        w1 = t;
    } else {
        theta = acos(dot);
        s = sin(theta);
        w0 = sin((1.0 - t) * theta) / s;
        w1 = sin(t * theta) / s;
    }
    o->x = w0 * a->x + w1 * bb.x;
    o->y = w0 * a->y + w1 * bb.y;
    o->z = w0 * a->z + w1 * bb.z;
    o->w = w0 * a->w + w1 * bb.w;
    zap_renorm(o);
}
