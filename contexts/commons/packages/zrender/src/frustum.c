/* SPDX-License-Identifier: Apache-2.0 */
#include "render_math.h"

static int plane_norm(zrender_plane *p, double a, double b, double c, double d)
{
    float n[3];
    double scale, nd;
    if (!norm_from(n, a, b, c))
        return 0;
    scale = fabs(a);
    if (fabs(b) > scale)
        scale = fabs(b);
    if (fabs(c) > scale)
        scale = fabs(c);
    nd = (d / scale) / sqrt((a / scale) * (a / scale) + (b / scale) * (b / scale) +
                            (c / scale) * (c / scale));
    if (!isfinite(nd))
        return 0;
    p->n[0] = n[0];
    p->n[1] = n[1];
    p->n[2] = n[2];
    p->d = (float)nd;
    return fin(p->d);
}

static void row_sum(const float *m, unsigned r0, unsigned r1, float s, double *o)
{
    o[0] = (double)m[r0] + (double)s * (double)m[r1];
    o[1] = (double)m[4u + r0] + (double)s * (double)m[4u + r1];
    o[2] = (double)m[8u + r0] + (double)s * (double)m[8u + r1];
    o[3] = (double)m[12u + r0] + (double)s * (double)m[12u + r1];
}

bool zrender_frustum_from_vp(zrender_frustum *out, const float view_proj[16])
{
    static const unsigned k_side[6] = { 0u, 0u, 1u, 1u, 2u, 2u };
    static const float k_sign[6] = { 1.f, -1.f, 1.f, -1.f, 1.f, -1.f };
    zrender_frustum tmp;
    unsigned i;
    if (!out || !view_proj)
        return false;
    for (i = 0; i < 16u; i++) {
        if (!fin(view_proj[i]))
            return false;
    }
    for (i = 0; i < 6u; i++) {
        double c[4];
        row_sum(view_proj, 3u, k_side[i], k_sign[i], c);
        if (!plane_norm(&tmp.planes[i], c[0], c[1], c[2], c[3]))
            return false;
    }
    *out = tmp;
    return true;
}

static float pick_axis(float n, float lo, float hi, int toward_normal)
{
    int use_hi = n >= 0.f;
    if (!toward_normal)
        use_hi = !use_hi;
    return use_hi ? hi : lo;
}

static int aabb_corner(const float n[3], const float bmin[3], const float bmax[3],
                       int toward_normal, float *px, float *py, float *pz)
{
    if (!fin3(n) || !fin3(bmin) || !fin3(bmax))
        return 0;
    *px = pick_axis(n[0], bmin[0], bmax[0], toward_normal);
    *py = pick_axis(n[1], bmin[1], bmax[1], toward_normal);
    *pz = pick_axis(n[2], bmin[2], bmax[2], toward_normal);
    return fin(*px) && fin(*py) && fin(*pz);
}

int zrender_frustum_test_aabb(const zrender_frustum *frustum, const float bmin[3],
                              const float bmax[3])
{
    int cross = 0;
    unsigned i;
    if (!frustum || !bmin || !bmax)
        return ZRENDER_CULL_OUT;
    for (i = 0; i < 3u; i++) {
        if (!fin(bmin[i]) || !fin(bmax[i]) || bmin[i] > bmax[i])
            return ZRENDER_CULL_OUT;
    }
    for (i = 0; i < 6u; i++) {
        float px, py, pz, dist;
        const zrender_plane *p = &frustum->planes[i];
        if (!aabb_corner(p->n, bmin, bmax, 1, &px, &py, &pz))
            return ZRENDER_CULL_OUT;
        dist = px * p->n[0] + py * p->n[1] + pz * p->n[2] + p->d;
        if (dist < 0.f)
            return ZRENDER_CULL_OUT;
        if (!aabb_corner(p->n, bmin, bmax, 0, &px, &py, &pz))
            return ZRENDER_CULL_OUT;
        dist = px * p->n[0] + py * p->n[1] + pz * p->n[2] + p->d;
        if (dist < 0.f)
            cross = 1;
    }
    return cross ? ZRENDER_CULL_CROSS : ZRENDER_CULL_IN;
}

int zrender_frustum_test_sphere(const zrender_frustum *frustum, const float center[3],
                                float radius)
{
    int cross = 0;
    unsigned i;
    if (!frustum || !fin3(center) || !fin(radius) || radius < 0.f)
        return ZRENDER_CULL_OUT;
    for (i = 0; i < 6u; i++) {
        const zrender_plane *p = &frustum->planes[i];
        float dist = center[0] * p->n[0] + center[1] * p->n[1] + center[2] * p->n[2] + p->d;
        if (!fin(dist))
            return ZRENDER_CULL_OUT;
        if (dist < -radius)
            return ZRENDER_CULL_OUT;
        if (dist < radius)
            cross = 1;
    }
    return cross ? ZRENDER_CULL_CROSS : ZRENDER_CULL_IN;
}
