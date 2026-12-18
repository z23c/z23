/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdebris_int.h"

#include <string.h>

bool zdb_finite(float v)
{
    uint32_t u;
    memcpy(&u, &v, sizeof u);
    return (u & 0x7f800000u) != 0x7f800000u;
}

bool zdb_v2_finite(struct zdb_v2 v)
{
    if (!zdb_finite(v.x)) return 0;
    if (!zdb_finite(v.y)) return 0;
    return 1;
}

bool zdb_v3_finite(struct zdb_v3 v)
{
    if (!zdb_finite(v.x)) return 0;
    if (!zdb_finite(v.y)) return 0;
    if (!zdb_finite(v.z)) return 0;
    return 1;
}

bool zdb_pot(uint32_t n)
{
    if (n == 0) return 0;
    return (n & (n - 1u)) == 0u;
}

bool zdb_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t pa, pb, ae, be;
    if (!a || !b || an == 0 || bn == 0) return 0;
    pa = (uintptr_t)a;
    pb = (uintptr_t)b;
    if (an > (size_t)(UINTPTR_MAX - pa)) return 1;
    if (bn > (size_t)(UINTPTR_MAX - pb)) return 1;
    ae = pa + an;
    be = pb + bn;
    if (pa < be && pb < ae) return 1;
    return 0;
}

int zdb_any_overlap(const struct zdb_span *s, uint32_t n)
{
    uint32_t i, j;
    if (!s) return 0;
    for (i = 0; i < n; i++) {
        for (j = i + 1; j < n; j++) {
            if (!s[i].p || !s[j].p) continue;
            if (s[i].p == s[j].p) return 1;
            if (zdb_overlap(s[i].p, s[i].n, s[j].p, s[j].n)) return 1;
        }
    }
    return 0;
}

double zdb_sq(double v)
{
    volatile double s = v * v;
    return s;
}

double zdb_dot2(double x, double y)
{
    volatile double xx = x * x;
    volatile double yy = y * y;
    volatile double s = xx + yy;
    return s;
}

double zdb_dot3(double x, double y, double z)
{
    volatile double xx = x * x;
    volatile double yy = y * y;
    volatile double zz = z * z;
    volatile double s = xx + yy + zz;
    return s;
}

float zdb_lerp(float a, float b, float t)
{
    volatile float d = b - a;
    volatile float p = d * t;
    volatile float s = a + p;
    return s;
}

float zdb_madd(float a, float b, float c)
{
    volatile float p = a * b;
    volatile float s = c + p;
    return s;
}

static float zdb_ln1p(float f)
{
    float term = f;
    float sum = 0.f;
    int n;
    for (n = 1; n <= 12; n++) {
        volatile float add = (n & 1) ? term : -term;
        volatile float next = sum + add / (float)n;
        volatile float grown = term * f;
        sum = next;
        term = grown;
    }
    return sum;
}

static float zdb_log2(float x)
{
    uint32_t bits;
    int exp;
    float m, f, ln, l2, s;
    if (!(x > 0.f)) return -126.f;
    memcpy(&bits, &x, sizeof bits);
    exp = (int)((bits >> 23) & 255u);
    if (exp == 0) return -126.f;
    if (exp == 255) return 128.f;
    exp -= 127;
    bits = (bits & 0x7fffffu) | 0x3f800000u;
    memcpy(&m, &bits, sizeof m);
    if (m > 1.41421356f) {
        m *= 0.5f;
        exp += 1;
    }
    f = m - 1.f;
    ln = zdb_ln1p(f);
    l2 = ln * 1.4426950408889634f;
    s = (float)exp + l2;
    return s;
}

static float zdb_exp_small(float y)
{
    float term = 1.f;
    float sum = 1.f;
    int n;
    for (n = 1; n <= 12; n++) {
        volatile float t = term * y / (float)n;
        volatile float s = sum + t;
        term = t;
        sum = s;
    }
    return sum;
}

static float zdb_scale2(float p, int n)
{
    uint32_t bits;
    int e;
    memcpy(&bits, &p, sizeof bits);
    e = (int)((bits >> 23) & 255u) + n;
    if (e <= 0) return 0.f;
    if (e >= 255) return 1.0e30f;
    bits = (bits & 0x807fffffu) | ((uint32_t)e << 23);
    memcpy(&p, &bits, sizeof bits);
    return p;
}

static float zdb_exp2(float x)
{
    int n;
    float f, y;
    if (x < -120.f) return 0.f;
    if (x > 120.f) return 1.0e30f;
    n = (int)x;
    if ((float)n > x) n -= 1;
    f = x - (float)n;
    y = zdb_exp_small(f * 0.6931471805599453f);
    return zdb_scale2(y, n);
}

float zdb_unit_pow(float u, float e)
{
    float y;
    if (!(u > 0.f)) return 0.f;
    if (u >= 1.f) return 1.f;
    if (!(e > 0.f)) return u;
    y = zdb_exp2(e * zdb_log2(u));
    if (!(y > 0.f)) return 0.f;
    if (y > 1.f) return 1.f;
    return y;
}

static double zdb_inv_sqrt(double x)
{
    union {
        double d;
        uint64_t u;
    } v;
    double y;
    int i;
    v.d = x;
    v.u = UINT64_C(0x5fe6ec85e7de30da) - (v.u >> 1);
    y = v.d;
    for (i = 0; i < 3; i++) {
        volatile double y2 = y * y;
        volatile double half = x * 0.5;
        volatile double t = half * y2;
        volatile double nrm = 1.5 - t;
        volatile double z = y * nrm;
        y = z;
    }
    return y;
}

bool zdb_unit3(struct zdb_v3 v, struct zdb_v3 *out)
{
    double l2, inv;
    if (!out || !zdb_v3_finite(v)) return 0;
    l2 = zdb_dot3(v.x, v.y, v.z);
    if (!(l2 > 1.0e-20)) return 0;
    inv = zdb_inv_sqrt(l2);
    out->x = (float)((double)v.x * inv);
    out->y = (float)((double)v.y * inv);
    out->z = (float)((double)v.z * inv);
    return 1;
}

static float zdb_cross(float ay, float bz, float az, float by)
{
    volatile float p = ay * bz;
    volatile float q = az * by;
    volatile float s = p - q;
    return s;
}

void zdb_basis(struct zdb_v3 n, struct zdb_v3 *t, struct zdb_v3 *b)
{
    struct zdb_v3 a, c;
    if (!t || !b) return;
    a.x = 0.f;
    a.y = 1.f;
    a.z = 0.f;
    if (n.y > 0.9f || n.y < -0.9f) {
        a.x = 1.f;
        a.y = 0.f;
    }
    c.x = zdb_cross(a.y, n.z, a.z, n.y);
    c.y = zdb_cross(a.z, n.x, a.x, n.z);
    c.z = zdb_cross(a.x, n.y, a.y, n.x);
    if (!zdb_unit3(c, t)) {
        t->x = 1.f;
        t->y = 0.f;
        t->z = 0.f;
    }
    b->x = zdb_cross(n.y, t->z, n.z, t->y);
    b->y = zdb_cross(n.z, t->x, n.x, t->z);
    b->z = zdb_cross(n.x, t->y, n.y, t->x);
    if (!zdb_unit3(*b, b)) {
        b->x = 0.f;
        b->y = 0.f;
        b->z = 1.f;
    }
}

int zdb_axis_ok(float a, float b, float radius)
{
    float lim;
    if (!zdb_finite(a) || !zdb_finite(b)) return 0;
    if (!zdb_finite(radius) || radius < 0.01f) return 0;
    if (!(b >= a)) return 0;
    lim = radius * 8000.f;
    if (a < -lim || b > lim) return 0;
    if ((double)b - (double)a > (double)radius * 20000.0) return 0;
    return 1;
}
