/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zanimpack_priv.h"

#include <math.h>
#include <string.h>

static int eps_ok(double e)
{
    if (!zap_finite(e)) return 0;
    return e >= 0.0;
}

static int times_ok(const zanimpack_sample *k, uint16_t n, int64_t dur)
{
    uint16_t i;
    for (i = 0; i < n; i++) {
        if (k[i].time_us < 0) return 0;
        if (k[i].time_us > dur) return 0;
        if (i > 0 && k[i].time_us <= k[i - 1].time_us) return 0;
    }
    return 1;
}

static int quat_ok(const zanimpack_quat *q)
{
    volatile double s, s1, s2, s3, d;
    if (!zap_finite(q->x) || !zap_finite(q->y)) return 0;
    if (!zap_finite(q->z) || !zap_finite(q->w)) return 0;
    s = q->x * q->x;
    s1 = s + q->y * q->y;
    s2 = s1 + q->z * q->z;
    s3 = s2 + q->w * q->w;
    d = s3 - 1.0;
    if (d < 0.0) d = -d;
    return d <= 1e-6;
}

static void align_q(const zanimpack_quat *ref, const zanimpack_quat *s,
                    zanimpack_quat *o)
{
    double d = ref->x * s->x + ref->y * s->y + ref->z * s->z + ref->w * s->w;
    if (d < 0.0) {
        o->x = -s->x;
        o->y = -s->y;
        o->z = -s->z;
        o->w = -s->w;
        return;
    }
    *o = *s;
}

static int quat_const(const zanimpack_sample *k, uint16_t n, double eps,
                      zanimpack_quat *mean)
{
    zanimpack_quat ref = k[0].q;
    zanimpack_quat a;
    double sx = 0, sy = 0, sz = 0, sw = 0;
    double vx = 0, vy = 0, vz = 0, vw = 0;
    double inv;
    uint16_t i;
    for (i = 0; i < n; i++) {
        align_q(&ref, &k[i].q, &a);
        sx += a.x;
        sy += a.y;
        sz += a.z;
        sw += a.w;
    }
    inv = 1.0 / (double)n;
    mean->x = sx * inv;
    mean->y = sy * inv;
    mean->z = sz * inv;
    mean->w = sw * inv;
    for (i = 0; i < n; i++) {
        double dx, dy, dz, dw;
        align_q(&ref, &k[i].q, &a);
        dx = a.x - mean->x;
        dy = a.y - mean->y;
        dz = a.z - mean->z;
        dw = a.w - mean->w;
        vx += dx * dx;
        vy += dy * dy;
        vz += dz * dz;
        vw += dw * dw;
    }
    inv = 1.0 / (double)n;
    if (vx * inv >= eps) return 0;
    if (vy * inv >= eps) return 0;
    if (vz * inv >= eps) return 0;
    if (vw * inv >= eps) return 0;
    {
        volatile double s = mean->x * mean->x;
        volatile double s1 = s + mean->y * mean->y;
        volatile double s2 = s1 + mean->z * mean->z;
        volatile double s3 = s2 + mean->w * mean->w;
        double g;
        if (!(s3 > 0.0)) return 0;
        g = 1.0 / sqrt(s3);
        mean->x *= g;
        mean->y *= g;
        mean->z *= g;
        mean->w *= g;
    }
    return 1;
}

static void vec_mean(const zanimpack_sample *k, uint16_t n, zanimpack_vec3 *m)
{
    double sx = 0, sy = 0, sz = 0, inv;
    uint16_t i;
    for (i = 0; i < n; i++) {
        sx += k[i].v.x;
        sy += k[i].v.y;
        sz += k[i].v.z;
    }
    inv = 1.0 / (double)n;
    m->x = sx * inv;
    m->y = sy * inv;
    m->z = sz * inv;
}

static double axis_of(const zanimpack_vec3 *v, int axis)
{
    if (axis == 0) return v->x;
    if (axis == 1) return v->y;
    return v->z;
}

static int vec_const(const zanimpack_sample *k, uint16_t n, double eps,
                     zanimpack_vec3 *mean)
{
    int axis;
    vec_mean(k, n, mean);
    for (axis = 0; axis < 3; axis++) {
        double acc = 0;
        uint16_t i;
        for (i = 0; i < n; i++) {
            double d = axis_of(&k[i].v, axis) - axis_of(mean, axis);
            acc += d * d;
        }
        if (acc / (double)n >= eps) return 0;
    }
    return 1;
}

static int vec_finite(const zanimpack_sample *k, uint16_t n)
{
    uint16_t i;
    for (i = 0; i < n; i++) {
        if (!zap_finite(k[i].v.x)) return 0;
        if (!zap_finite(k[i].v.y)) return 0;
        if (!zap_finite(k[i].v.z)) return 0;
    }
    return 1;
}

static void box_point(zap_plan *p, double x, double y, double z)
{
    p->min_x = x;
    p->max_x = x;
    p->min_y = y;
    p->max_y = y;
    p->min_z = z;
    p->max_z = z;
}

static void fill_x(const zanimpack_sample *k, uint16_t n, zap_plan *p)
{
    uint16_t i;
    p->min_x = k[0].v.x;
    p->max_x = k[0].v.x;
    for (i = 1; i < n; i++) {
        if (k[i].v.x < p->min_x) p->min_x = k[i].v.x;
        if (k[i].v.x > p->max_x) p->max_x = k[i].v.x;
    }
}

static void fill_y(const zanimpack_sample *k, uint16_t n, zap_plan *p)
{
    uint16_t i;
    p->min_y = k[0].v.y;
    p->max_y = k[0].v.y;
    for (i = 1; i < n; i++) {
        if (k[i].v.y < p->min_y) p->min_y = k[i].v.y;
        if (k[i].v.y > p->max_y) p->max_y = k[i].v.y;
    }
}

static void fill_z(const zanimpack_sample *k, uint16_t n, zap_plan *p)
{
    uint16_t i;
    p->min_z = k[0].v.z;
    p->max_z = k[0].v.z;
    for (i = 1; i < n; i++) {
        if (k[i].v.z < p->min_z) p->min_z = k[i].v.z;
        if (k[i].v.z > p->max_z) p->max_z = k[i].v.z;
    }
}

static int plan_rot(const zanimpack_track_in *t, zap_plan *p)
{
    uint16_t i;
    for (i = 0; i < t->key_count; i++) {
        if (!quat_ok(&t->keys[i].q)) return ZANIMPACK_ERR_RANGE;
    }
    if (quat_const(t->keys, t->key_count, t->const_eps, &p->qmean)) {
        p->constant = 1;
        p->stored = 1;
    }
    return ZANIMPACK_OK;
}

static int plan_vec(const zanimpack_track_in *t, zap_plan *p)
{
    zanimpack_vec3 mean;
    if (!vec_finite(t->keys, t->key_count)) return ZANIMPACK_ERR_RANGE;
    if (vec_const(t->keys, t->key_count, t->const_eps, &mean)) {
        p->constant = 1;
        p->stored = 1;
        box_point(p, mean.x, mean.y, mean.z);
        return ZANIMPACK_OK;
    }
    fill_x(t->keys, t->key_count, p);
    fill_y(t->keys, t->key_count, p);
    fill_z(t->keys, t->key_count, p);
    if (!zap_finite(p->max_x - p->min_x) ||
        !zap_finite(p->max_y - p->min_y) ||
        !zap_finite(p->max_z - p->min_z)) {
        return ZANIMPACK_ERR_RANGE;
    }
    return ZANIMPACK_OK;
}

int zap_plan_one(const zanimpack_track_in *t, int64_t dur, zap_plan *p)
{
    memset(p, 0, sizeof *p);
    if (!t->keys) return ZANIMPACK_ERR_NULL;
    if (t->key_count == 0) return ZANIMPACK_ERR_RANGE;
    if (t->key_count > ZANIMPACK_MAX_KEYS) return ZANIMPACK_ERR_RANGE;
    if (t->channel > ZANIMPACK_CH_SCALE) return ZANIMPACK_ERR_RANGE;
    if (!eps_ok(t->const_eps)) return ZANIMPACK_ERR_RANGE;
    if (!times_ok(t->keys, t->key_count, dur)) return ZANIMPACK_ERR_RANGE;
    p->bone = t->bone;
    p->channel = t->channel;
    p->keys = t->keys;
    p->src_n = t->key_count;
    p->t0 = t->keys[0].time_us;
    p->stored = t->key_count;
    if (t->channel == ZANIMPACK_CH_ROT) return plan_rot(t, p);
    return plan_vec(t, p);
}

uint16_t zap_q16(double v, double lo, double hi)
{
    volatile double span = hi - lo;
    volatile double t, scaled, nudged;
    int64_t q;
    if (!zap_finite(span) || !(span > 0.0)) return 0;
    t = (v - lo) / span;
    if (!zap_finite(t) || t < 0.0) t = 0.0;
    if (t > 1.0) t = 1.0;
    scaled = t * 65535.0;
    nudged = scaled + 0.5;
    q = (int64_t)nudged;
    if (q < 0) q = 0;
    if (q > 65535) q = 65535;
    return (uint16_t)q;
}

double zap_dq16(unsigned q, double lo, double hi)
{
    volatile double span = hi - lo;
    volatile double t, add;
    if (!zap_finite(span) || !(span > 0.0)) return lo;
    t = (double)q / 65535.0;
    add = t * span;
    return lo + add;
}
