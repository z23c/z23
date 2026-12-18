/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztb_internal.h"

#include <math.h>

static const double ztb_pi = 3.14159265358979323846;

typedef struct {
    double t, n[3];
    uint32_t id;
} ztb_hit;

static uint64_t mix64(uint64_t z)
{
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static double u01(uint64_t *state)
{
    *state += UINT64_C(0x9e3779b97f4a7c15);
    return (double)(mix64(*state) >> 11) * (1.0 / 9007199254740992.0);
}

static double dot3(const double a[3], const double b[3])
{
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

static double length3(const double a[3])
{
    return sqrt(dot3(a, a));
}

static void crossf(const float a[3], const float b[3], double o[3])
{
    o[0] = (double)a[1] * b[2] - (double)a[2] * b[1];
    o[1] = (double)a[2] * b[0] - (double)a[0] * b[2];
    o[2] = (double)a[0] * b[1] - (double)a[1] * b[0];
}

static double rough_scale(float rough, double ndl)
{
    double r2 = (double)rough * (double)rough;
    double a = 1.0 - 0.5 * r2 / (r2 + 0.33);
    double b = 0.45 * r2 / (r2 + 0.09);
    double s = a + b * ndl;
    return s > 0.0 ? s : 0.0;
}

static bool slab(const ztb_aabb *box, const double o[3], const double d[3],
                 double tmin, double *tout, double nout[3])
{
    double t0 = tmin, t1 = 1e30;
    int axis = -1;
    double face = 1;
    for (int a = 0; a < 3; ++a) {
        if (d[a] == 0.0) {
            if (o[a] < box->min[a] || o[a] > box->max[a]) return false;
            continue;
        }
        double inv = 1.0 / d[a];
        double ta = (box->min[a] - o[a]) * inv;
        double tb = (box->max[a] - o[a]) * inv;
        double na = -1;
        if (ta > tb) {
            double swap = ta;
            ta = tb;
            tb = swap;
            na = 1;
        }
        if (ta > t0) {
            t0 = ta;
            axis = a;
            face = na;
        }
        if (tb < t1) t1 = tb;
        if (t0 > t1) return false;
    }
    if (!(t0 < 1e30) || axis < 0) return false;
    *tout = t0;
    nout[0] = nout[1] = nout[2] = 0;
    nout[axis] = face;
    return true;
}

static bool closest(const ztb_scene *sc, const double o[3], const double d[3],
                    double tmin, ztb_hit *h)
{
    bool found = false;
    h->t = 1e30;
    for (uint32_t i = 0; i < sc->surface_count; ++i) {
        double t, n[3];
        if (!slab(&sc->surfaces[i].box, o, d, tmin, &t, n) || t >= h->t)
            continue;
        h->t = t;
        h->n[0] = n[0];
        h->n[1] = n[1];
        h->n[2] = n[2];
        h->id = i;
        found = true;
    }
    return found;
}

static bool blocked(const ztb_scene *sc, const double o[3], const double d[3],
                    double dist)
{
    for (uint32_t i = 0; i < sc->surface_count; ++i) {
        double t, n[3];
        if (slab(&sc->surfaces[i].box, o, d, 1e-4, &t, n) && t < dist - 1e-4)
            return true;
    }
    return false;
}

static void basis(const double n[3], double t[3], double b[3])
{
    double ax = fabs(n[0]) < 0.9 ? 1.0 : 0.0;
    double ay = fabs(n[0]) < 0.9 ? 0.0 : 1.0;
    t[0] = ay * n[2];
    t[1] = -ax * n[2];
    t[2] = ax * n[1] - ay * n[0];
    double len = length3(t);
    if (!(len > 0.0)) len = 1.0;
    t[0] /= len;
    t[1] /= len;
    t[2] /= len;
    b[0] = n[1] * t[2] - n[2] * t[1];
    b[1] = n[2] * t[0] - n[0] * t[2];
    b[2] = n[0] * t[1] - n[1] * t[0];
}

static void cosine_dir(uint64_t *rng, const double n[3], double d[3])
{
    double u = u01(rng);
    double phi = 6.28318530717958647692 * u01(rng);
    double r = sqrt(u), y = sqrt(1.0 - u), t[3], b[3];
    basis(n, t, b);
    double c = cos(phi), s = sin(phi);
    d[0] = t[0] * r * c + n[0] * y + b[0] * r * s;
    d[1] = t[1] * r * c + n[1] * y + b[1] * r * s;
    d[2] = t[2] * r * c + n[2] * y + b[2] * r * s;
}

static void add_point(const ztb_scene *sc, const ztb_light *L, const double p[3],
                      const double n[3], const float albedo[3], float rough,
                      double rgb[3])
{
    double w[3] = {L->position[0] - p[0], L->position[1] - p[1],
                   L->position[2] - p[2]};
    double d2 = dot3(w, w);
    if (!(d2 > 1e-12)) return;
    double inv = 1.0 / sqrt(d2);
    double dir[3] = {w[0] * inv, w[1] * inv, w[2] * inv};
    double ndl = dot3(n, dir);
    if (!(ndl > 0.0) || blocked(sc, p, dir, 1.0 / inv)) return;
    double scale = rough_scale(rough, ndl) * ndl / (d2 * ztb_pi);
    rgb[0] += (double)albedo[0] * (double)L->radiance[0] * scale;
    rgb[1] += (double)albedo[1] * (double)L->radiance[1] * scale;
    rgb[2] += (double)albedo[2] * (double)L->radiance[2] * scale;
}

static void add_area(const ztb_scene *sc, const ztb_light *L, uint64_t *rng,
                     const double p[3], const double n[3], const float albedo[3],
                     float rough, double rgb[3])
{
    double su = u01(rng), sv = u01(rng), ln[3];
    crossf(L->edge_u, L->edge_v, ln);
    if (!(length3(ln) > 1e-8)) return;
    double q[3] = {L->position[0] + su * L->edge_u[0] + sv * L->edge_v[0],
                   L->position[1] + su * L->edge_u[1] + sv * L->edge_v[1],
                   L->position[2] + su * L->edge_u[2] + sv * L->edge_v[2]};
    double w[3] = {q[0] - p[0], q[1] - p[1], q[2] - p[2]};
    double d2 = dot3(w, w);
    if (!(d2 > 1e-12)) return;
    double inv = 1.0 / sqrt(d2);
    double dir[3] = {w[0] * inv, w[1] * inv, w[2] * inv};
    double ndl = dot3(n, dir);
    double cos_l = fabs(dot3(ln, dir));
    if (!(ndl > 0.0) || !(cos_l > 0.0)) return;
    if (blocked(sc, p, dir, 1.0 / inv)) return;
    double scale = rough_scale(rough, ndl) * ndl * cos_l / (d2 * ztb_pi);
    rgb[0] += (double)albedo[0] * (double)L->radiance[0] * scale;
    rgb[1] += (double)albedo[1] * (double)L->radiance[1] * scale;
    rgb[2] += (double)albedo[2] * (double)L->radiance[2] * scale;
}

static void direct_only(const ztb_scene *sc, uint64_t *rng, const double p[3],
                        const double n[3], const float albedo[3], float rough,
                        double rgb[3])
{
    for (uint32_t i = 0; i < sc->light_count; ++i) {
        const ztb_light *L = &sc->lights[i];
        if (L->kind == ZTB_LIGHT_POINT)
            add_point(sc, L, p, n, albedo, rough, rgb);
        else
            add_area(sc, L, rng, p, n, albedo, rough, rgb);
    }
}

static void shade(const ztb_scene *sc, uint64_t *rng, const double p[3],
                  const double n[3], const float albedo[3], float rough,
                  const float emissive[3], double rgb[3])
{
    rgb[0] += (double)emissive[0] + (double)albedo[0] * (double)sc->sky[0];
    rgb[1] += (double)emissive[1] + (double)albedo[1] * (double)sc->sky[1];
    rgb[2] += (double)emissive[2] + (double)albedo[2] * (double)sc->sky[2];
    direct_only(sc, rng, p, n, albedo, rough, rgb);
}

static void face_normal(const double n[3], const double dir[3], double out[3])
{
    double s = dot3(n, dir) > 0.0 ? -1.0 : 1.0;
    out[0] = n[0] * s;
    out[1] = n[1] * s;
    out[2] = n[2] * s;
}

static void bounce(const ztb_scene *sc, uint64_t *rng, const double p[3],
                   const double n[3], const float albedo[3], double rgb[3])
{
    double dir[3];
    cosine_dir(rng, n, dir);
    ztb_hit h = {0};
    if (!closest(sc, p, dir, 1e-4, &h)) return;
    const ztb_surface *surf = &sc->surfaces[h.id];
    double sn[3], hp[3], inc[3] = {0, 0, 0};
    face_normal(h.n, dir, sn);
    hp[0] = p[0] + dir[0] * h.t + sn[0] * 1e-4;
    hp[1] = p[1] + dir[1] * h.t + sn[1] * 1e-4;
    hp[2] = p[2] + dir[2] * h.t + sn[2] * 1e-4;
    shade(sc, rng, hp, sn, surf->albedo, surf->roughness, surf->emissive, inc);
    rgb[0] += (double)albedo[0] * inc[0];
    rgb[1] += (double)albedo[1] * inc[1];
    rgb[2] += (double)albedo[2] * inc[2];
}

void ztb_transport(const ztb_scene *sc, uint64_t *rng, const double p[3],
                   const double n[3], const float albedo[3], float rough,
                   const float emissive[3], double rgb[3])
{
    shade(sc, rng, p, n, albedo, rough, emissive, rgb);
    bounce(sc, rng, p, n, albedo, rgb);
}
