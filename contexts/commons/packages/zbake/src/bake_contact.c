/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Adapted from nim442/cdmx-eagle 94d5096d864e3847968b1efdf0bc9f74d928d27a
 * src/native/contact-atlas.js and src/native/shaders/grounding.wgsl
 * (MIT, Copyright (c) 2026 nim442).
 */
#include "zbk_internal.h"
#include <math.h>
#include <string.h>

static size_t stride(uint32_t n) { return (size_t)n * n * 4; }

size_t zbk_atlas_bytes(uint32_t n, uint32_t layers)
{
    if (n < 16 || n > 512 || (n & (n-1)) || !layers || layers > 192)
        return 0;
    size_t total = 0;
    for (int level = 0; level < 6 && n; ++level, n >>= 1)
        total += stride(n) * layers;
    return total;
}

static bool valid(struct zbk_atlas a, uint32_t layer)
{
    size_t need = zbk_atlas_bytes(a.size, a.layers);
    return a.data && need && a.bytes >= need && layer && layer <= a.layers;
}

static void reduce(uint8_t *dst, const uint8_t *src, uint32_t n)
{
    for (uint32_t y = 0; y < n; y += 2)
        for (uint32_t x = 0; x < n; x += 2)
            for (int c = 0; c < 4; ++c) {
                const uint8_t *p = src + (y*n+x)*4 + c;
                *dst++ = (uint8_t)((p[0] + p[4] + p[4*n] + p[4*n+4] + 2) >> 2);
            }
}

enum zbk_status zbk_pack(struct zbk_atlas a, uint32_t layer, const uint8_t *src, size_t bytes)
{
    if (!valid(a, layer) || !src || bytes != stride(a.size))
        return ZBK_ERR_ARG;
    uint32_t n = a.size;
    uint8_t *base = a.data, *prev = base + (layer-1)*stride(n);
    memmove(prev, src, bytes);
    for (int level = 1; level < 6 && n > 1; ++level) {
        base += stride(n) * a.layers;
        uint8_t *dst = base + (layer-1)*stride(n/2);
        reduce(dst, prev, n);
        prev = dst;
        n >>= 1;
    }
    return ZBK_OK;
}

static bool finite_array(const double *v, int n)
{
    for (int i = 0; i < n; ++i)
        if (!isfinite(v[i]))
            return false;
    return true;
}

static bool area_valid(struct zbk_area a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z) &&
           isfinite(a.rx) && isfinite(a.rz) && a.rx > 0 && a.rz > 0 &&
           fabs(hypot(a.cosine, a.sine) - 1) < 1e-6;
}

static bool yaw(const double *m, double w, double d)
{
    return w > 0 && d > 0 && m[5] > 0 && !m[1] && !m[4] && !m[6] && !m[9] &&
           fabs(m[0]/w - m[10]/d) < 1e-6 && fabs(m[8]/w + m[2]/d) < 1e-6;
}

enum zbk_status zbk_place(uint32_t layer, const double s[5], const double m[12],
                          struct zbk_area *out)
{
    if (!s || !m || !out || !layer || layer > 192 || !finite_array(s, 5) ||
        !finite_array(m, 12) || s[2] <= 0 || s[3] <= 0)
        return ZBK_ERR_ARG;
    double w = hypot(m[0], m[8]), d = hypot(m[2], m[10]);
    if (!yaw(m, w, d))
        return ZBK_ERR_ARG;
    double x = s[0] + s[2]/2, z = s[1] + s[3]/2;
    struct zbk_area a = {m[3] + x*m[0] + z*m[2], m[7] + m[5]*s[4],
                         m[11] + x*m[8] + z*m[10], w*s[2]/2, d*s[3]/2,
                         m[0]/w, -m[8]/w, layer};
    if (!area_valid(a))
        return ZBK_ERR_VALUE;
    *out = a;
    return ZBK_OK;
}

static double sat(double x) { return fmin(1, fmax(0, x)); }

static void bilinear(const uint8_t *p, uint32_t n, double u, double v, struct zbk_contact *out)
{
    double x = fmax(0, u*n-.5), z = fmax(0, v*n-.5);
    uint32_t i = (uint32_t)x, j = (uint32_t)z;
    uint32_t right = i+1 < n ? 4 : 0, down = j+1 < n ? n*4 : 0;
    p += 4*(j*n+i);
    double fx = x-i, fz = z-j, c[4];
    for (int k = 0; k < 4; ++k, ++p)
        c[k] = (1-fz)*((1-fx)*p[0] + fx*p[right]) +
               fz*((1-fx)*p[down] + fx*p[down+right]);
    *out = (struct zbk_contact){c[0]/255, c[1]/255,
                                (c[2]-128)/(255*1.75), (c[3]-128)/(255*1.75)};
}

enum zbk_status zbk_sample(struct zbk_atlas a, struct zbk_area b, double x, double z,
                           uint32_t level, struct zbk_contact *out)
{
    if (!out || !valid(a, b.layer) || !area_valid(b) || !isfinite(x) || !isfinite(z) ||
        level >= 6 || !(a.size >> level))
        return ZBK_ERR_ARG;
    x -= b.x;
    z -= b.z;
    double u = .5 + .5*((x*b.cosine - z*b.sine)/b.rx);
    double v = .5 + .5*((x*b.sine + z*b.cosine)/b.rz);
    if (!(u >= 0 && u <= 1 && v >= 0 && v <= 1)) {
        *out = (struct zbk_contact){0};
        return ZBK_OK;
    }
    for (uint32_t k = 0; k < level; ++k)
        a.data += stride(a.size >> k) * a.layers;
    uint32_t n = a.size >> level;
    bilinear(a.data + (b.layer-1)*stride(n), n, u, v, out);
    return ZBK_OK;
}

double zbk_visibility(struct zbk_contact c, struct zbk_area a, double sun_x, double sun_z)
{
    double x = sun_x*a.cosine - sun_z*a.sine;
    double z = sun_x*a.sine + sun_z*a.cosine;
    double sky = c.mx*x + c.mz*z;
    return exp(-fmax(0, .947*c.pencil + .557*c.halo - .51*sky));
}

double zbk_compose(double visibility, double ambient, double bounce,
                   double dynamic, double shadow)
{
    return sat((sat(ambient)*sat(visibility) + sat(bounce) + sat(dynamic)) * (1-sat(shadow)));
}
