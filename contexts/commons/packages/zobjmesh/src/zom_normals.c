/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zom_internal.h"

static double dabs(double v)
{
    return v < 0 ? -v : v;
}

void zom_unit_vec(const double *in, float *out)
{
    double x = in[0], y = in[1], z = in[2];
    double scale = dabs(x);
    double sq, len;
    if (dabs(y) > scale) scale = dabs(y);
    if (dabs(z) > scale) scale = dabs(z);
    if (scale == 0) {
        out[0] = out[1] = out[2] = 0;
        return;
    }
    x /= scale;
    y /= scale;
    z /= scale;
    sq = x * x + y * y + z * z;
    len = sq;
    for (int i = 0; i < 8; i++) len = 0.5 * (len + sq / len);
    out[0] = (float)(x / len);
    out[1] = (float)(y / len);
    out[2] = (float)(z / len);
}


static void tri_cross(const float *a, const float *b, const float *c, double o[3])
{
    double e1x = (double)b[0] - (double)a[0];
    double e1y = (double)b[1] - (double)a[1];
    double e1z = (double)b[2] - (double)a[2];
    double e2x = (double)c[0] - (double)a[0];
    double e2y = (double)c[1] - (double)a[1];
    double e2z = (double)c[2] - (double)a[2];
    o[0] = e1y * e2z - e1z * e2y;
    o[1] = e1z * e2x - e1x * e2z;
    o[2] = e1x * e2y - e1y * e2x;
}

static int seen_v(const int32_t *ids, uint32_t n, int32_t v)
{
    for (uint32_t i = 0; i < n; i++)
        if (ids[i] == v) return 1;
    return 0;
}

void zom_add_poly_normal(double *smooth, const float *pos, const zom_corner *c,
                         uint32_t n)
{
    double sum[3] = {0, 0, 0};
    int32_t seen[ZOM_POLY];
    uint32_t ns = 0;
    for (uint32_t i = 1; i + 1 < n; i++) {
        double cr[3];
        tri_cross(pos + 3 * c[0].v, pos + 3 * c[i].v, pos + 3 * c[i + 1].v, cr);
        sum[0] += cr[0];
        sum[1] += cr[1];
        sum[2] += cr[2];
    }
    for (uint32_t i = 0; i < n; i++) {
        double *s;
        if (seen_v(seen, ns, c[i].v)) continue;
        seen[ns++] = c[i].v;
        s = smooth + 3 * c[i].v;
        s[0] += sum[0];
        s[1] += sum[1];
        s[2] += sum[2];
    }
}

static int tri_tb(const zom_vertex *a, const zom_vertex *b, const zom_vertex *c,
                  double t[3], double bt[3])
{
    double e1x = (double)b->pos[0] - a->pos[0];
    double e1y = (double)b->pos[1] - a->pos[1];
    double e1z = (double)b->pos[2] - a->pos[2];
    double e2x = (double)c->pos[0] - a->pos[0];
    double e2y = (double)c->pos[1] - a->pos[1];
    double e2z = (double)c->pos[2] - a->pos[2];
    double du1 = (double)b->uv[0] - a->uv[0];
    double dv1 = (double)b->uv[1] - a->uv[1];
    double du2 = (double)c->uv[0] - a->uv[0];
    double dv2 = (double)c->uv[1] - a->uv[1];
    double det = du1 * dv2 - du2 * dv1;
    double f;
    if (det > -1e-20 && det < 1e-20) return 0;
    f = 1.0 / det;
    t[0] = f * (dv2 * e1x - dv1 * e2x);
    t[1] = f * (dv2 * e1y - dv1 * e2y);
    t[2] = f * (dv2 * e1z - dv1 * e2z);
    bt[0] = f * (-du2 * e1x + du1 * e2x);
    bt[1] = f * (-du2 * e1y + du1 * e2y);
    bt[2] = f * (-du2 * e1z + du1 * e2z);
    return 1;
}

static void add_tb(zom_vertex *v, const double t[3], const double bt[3])
{
    v->sums.t[0] += t[0];
    v->sums.t[1] += t[1];
    v->sums.t[2] += t[2];
    v->sums.b[0] += bt[0];
    v->sums.b[1] += bt[1];
    v->sums.b[2] += bt[2];
}

void zom_accum_tangents(zom_vertex *verts, const uint32_t *index, size_t nidx)
{
    for (size_t i = 0; i + 2 < nidx; i += 3) {
        zom_vertex *a = &verts[index[i]];
        zom_vertex *b = &verts[index[i + 1]];
        zom_vertex *c = &verts[index[i + 2]];
        double t[3], bt[3];
        if (!tri_tb(a, b, c, t, bt)) continue;
        add_tb(a, t, bt);
        add_tb(b, t, bt);
        add_tb(c, t, bt);
    }
}

static void clear_frame(zom_vertex *v)
{
    v->tan[0] = v->tan[1] = v->tan[2] = v->tan[3] = 0;
    v->bitan[0] = v->bitan[1] = v->bitan[2] = 0;
}

static void store_frame(zom_vertex *v, const float t[3], float w, const double cr[3])
{
    v->tan[0] = t[0];
    v->tan[1] = t[1];
    v->tan[2] = t[2];
    v->tan[3] = w;
    v->bitan[0] = (float)(w * cr[0]);
    v->bitan[1] = (float)(w * cr[1]);
    v->bitan[2] = (float)(w * cr[2]);
}

static void finish_one(zom_vertex *v)
{
    double nx = v->nrm[0], ny = v->nrm[1], nz = v->nrm[2];
    double tx = v->sums.t[0], ty = v->sums.t[1], tz = v->sums.t[2];
    double dot = tx * nx + ty * ny + tz * nz;
    double nd = nx * nx + ny * ny + nz * nz;
    float unit[3];
    double cr[3], hd;
    float w;
    if (nd < 0.5) {
        clear_frame(v);
        return;
    }
    dot /= nd;
    double raw[3] = {tx - nx * dot, ty - ny * dot, tz - nz * dot};
    zom_unit_vec(raw, unit);
    if (unit[0] * unit[0] + unit[1] * unit[1] + unit[2] * unit[2] < 0.5f) {
        clear_frame(v);
        return;
    }
    cr[0] = ny * unit[2] - nz * unit[1];
    cr[1] = nz * unit[0] - nx * unit[2];
    cr[2] = nx * unit[1] - ny * unit[0];
    hd = cr[0] * v->sums.b[0] + cr[1] * v->sums.b[1] + cr[2] * v->sums.b[2];
    w = hd < 0.0 ? -1.f : 1.f;
    store_frame(v, unit, w, cr);
}

void zom_finish_tangents(zom_vertex *verts, size_t n)
{
    for (size_t i = 0; i < n; i++) finish_one(&verts[i]);
}
