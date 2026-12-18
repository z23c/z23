/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

double zc_index(enum zc_material material, double nm)
{
    static const double terms[4][4][2] = {
        [ZC_CROWN_GLASS] = {{1.03961212, .00600069867}, {.231792344, .0200179144},
                            {1.01046945, 103.560653}},
        [ZC_FLINT_GLASS] = {{1.73848403, .0136068604}, {.311168974, .0615960463},
                            {1.17490871, 121.922711}},
        [ZC_DIAMOND] = {{.3306, .175*.175}, {4.3356, .106*.106}},
        [ZC_WATER] = {{.5684027565, .005101829712}, {.1726177391, .01821153936},
                      {.02086189578, .02620722293}, {.1130748688, 10.69792721}}
    };
    if ((unsigned)material > ZC_WATER || !within(nm, 380, 780)) return NAN;
    double q = nm * nm * 1e-6, sum = 1;
    for (int i = 0; i < 4; ++i) {
        const double *pair = terms[material][i];
        sum += pair[0] * q / (q - pair[1]);
    }
    return sqrt(sum);
}

static zc_vec combine(double a, zc_vec u, double b, zc_vec v)
{
    return (zc_vec){a*u.x + b*v.x, a*u.y + b*v.y, a*u.z + b*v.z};
}

static bool unit(zc_vec *v)
{
    double scale = fmax(fabs(v->x), fmax(fabs(v->y), fabs(v->z)));
    if (!isfinite(scale) || scale == 0) return false;
    zc_vec t = {v->x/scale, v->y/scale, v->z/scale};
    double len = sqrt(t.x*t.x + t.y*t.y + t.z*t.z);
    if (!isfinite(len)) return false;
    *v = (zc_vec){t.x/len, t.y/len, t.z/len};
    return true;
}

static double square(double x)
{
    return x*x;
}

bool zc_snell(zc_vec d, zc_vec n, double from, double to, zc_split *out)
{
    if (!out || !unit(&d) || !unit(&n)) return false;
    if (!within(from, .001, 1000) || !within(to, .001, 1000)) return false;
    double dot = d.x*n.x + d.y*n.y + d.z*n.z;
    if (dot > 0) n = (zc_vec){-n.x, -n.y, -n.z};
    double c = fmin(1, fabs(dot)), eta = from/to;
    zc_split s = {.reflected = combine(1, d, 2*c, n)};
    double t2 = 1 - eta*eta*(1-c)*(1+c);
    if (from == to) {
        s.transmitted = d;
    } else if (t2 < 0) {
        s.tir = true;
        s.r = 1;
    } else {
        double t = sqrt(t2);
        s.transmitted = combine(eta, d, eta*c - t, n);
        s.r = .5 * (square((eta*c-t)/(eta*c+t)) + square((c-eta*t)/(c+eta*t)));
    }
    s.t = 1 - s.r;
    *out = s;
    return true;
}

static double halton(size_t i, size_t base)
{
    double value = 0, place = 1;
    while (i) {
        place /= (double)base;
        value += place * (double)(i % base);
        i /= base;
    }
    return value;
}

static bool valid(const zc_scene *s)
{
    if (!isfinite(zc_index(s->material, s->low_nm)) ||
        !within(s->high_nm, s->low_nm, 780) || !within(s->power, 0, 1e60))
        return false;
    double a = s->aperture;
    if (!within(a, 1e-12, 1e12) || !within(s->distance, 1e-12, 1e12)) return false;
    switch (s->surface) {
    case ZC_FLAT: return s->shape == 0;
    case ZC_LENS: return within(s->shape, a, 1e12);
    case ZC_WAVE: return within(s->shape, 0, a) && s->distance > s->shape;
    case ZC_PRISM: return within(s->shape, 0, 10) && s->distance > a*s->shape;
    default: return false;
    }
}

static zc_vec interface_normal(const zc_scene *s, double x, double y, double *z)
{
    double p = s->shape;
    *z = 0;
    if (s->surface == ZC_LENS) {
        double r2 = x*x + y*y, h = sqrt(fmax(0, p*p - r2));
        *z = -r2/(p+h);
        return (zc_vec){x, y, h};
    }
    if (s->surface == ZC_PRISM) {
        *z = -p*x;
        return (zc_vec){p, 0, 1};
    }
    double k = 3.141592653589793 / s->aperture;
    *z = p*sin(k*x)*cos(k*y);
    return (zc_vec){-p*k*cos(k*x)*cos(k*y), p*k*sin(k*x)*sin(k*y), 1};
}

static zc_hit trace(const zc_scene *s, size_t i, double flux)
{
    double nm = s->low_nm + (s->high_nm - s->low_nm)*halton(i, 5);
    double n = zc_index(s->material, nm);
    double radius = s->aperture * sqrt(halton(i, 2));
    double angle = 6.283185307179586 * halton(i, 3);
    double x = radius*cos(angle), y = radius*sin(angle), z;
    zc_vec normal = interface_normal(s, x, y, &z);
    bool exit_face = s->surface == ZC_LENS || s->surface == ZC_PRISM;
    if (exit_face) flux *= 1 - square((n-1)/(n+1));
    zc_split split;
    if (!zc_snell((zc_vec){0,0,1}, normal, exit_face ? n : 1,
                  exit_face ? 1 : n, &split) || split.transmitted.z <= 0)
        return (zc_hit){x, y, nm, 0};
    double path = (s->distance - z)/split.transmitted.z;
    return (zc_hit){x + path*split.transmitted.x, y + path*split.transmitted.y,
                    nm, flux*split.t};
}

bool zc_emit(const zc_scene *scene, size_t count, zc_hit *hits, size_t capacity)
{
    if (!scene || !hits || !count || count > ZC_LIMIT || count > capacity) return false;
    if (overlap(scene, sizeof *scene, hits, count*sizeof *hits) || !valid(scene)) return false;
    for (size_t i = 0; i < count; ++i)
        hits[i] = trace(scene, i+1, scene->power/(double)count);
    return true;
}
