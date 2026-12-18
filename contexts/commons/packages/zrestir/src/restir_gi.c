// SPDX-License-Identifier: Apache-2.0
#include "zrestir/zrestir.h"
#include <math.h>

static zrs_vec delta(zrs_vec a, zrs_vec b)
{
    return (zrs_vec){a.x - b.x, a.y - b.y, a.z - b.z};
}

static double dot(zrs_vec a, zrs_vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

bool zrs_similar(zrs_surface a, zrs_surface b)
{
    return a.depth > 0 && fabs(a.depth - b.depth) <= 0.1 * a.depth &&
           dot(a.normal, b.normal) >= 0.9;
}

double zrs_response(zrs_surface s, zrs_vec point, double *d2)
{
    zrs_vec d = delta(point, s.pos);
    *d2 = dot(d, d);
    if (!(*d2 > 1e-16) || !isfinite(*d2))
        return 0;
    double inv = 1 / sqrt(*d2);
    double cosine = fmax(0, dot(s.normal, d) * inv);
    double lobe = fmax(0, dot(s.reflection, d) * inv);
    for (int i = 0; i < 4; ++i)
        lobe *= lobe;
    return cosine * (s.diffuse + s.glossy * lobe);
}

// Solid angle per unit area of the secondary surface.
static double projected(zrs_sample y, zrs_vec p)
{
    zrs_vec d = delta(p, y.sample_pos);
    double d2 = dot(d, d);
    if (!(d2 > 1e-16))
        return 0;
    double cosine = fabs(dot(y.sample_normal, d)) / sqrt(d2);
    return cosine > 1e-10 ? cosine / d2 : 0;
}

double zrs_jacobian(zrs_sample y, zrs_vec receiver)
{
    double q = projected(y, y.visible_pos);
    double r = projected(y, receiver);
    double j = q > 0 ? r / q : 0;
    return j > 0 && isfinite(j) ? fmin(1e6, fmax(1e-6, j)) : 0;
}

double zrs_gi_target(zrs_surface s, zrs_sample y)
{
    double d2;
    double t = y.radiance * zrs_response(s, y.sample_pos, &d2);
    return t > 0 && isfinite(t) ? t : 0;
}

zrs_reservoir zrs_gi_initial(zrs_surface s, zrs_sample hit, double pdf)
{
    zrs_reservoir r = {};
    hit.visible_pos = s.pos;
    double t = zrs_gi_target(s, hit);
    if (pdf > 0 && isfinite(pdf)) {
        zrs_reservoir_update(&r, hit, t / pdf, 0);
        zrs_finish(&r, t);
    }
    return r;
}

void zrs_gi_reuse(zrs_pixel *p, const zrs_pixel *source, double u,
                  zrs_trace trace, void *context)
{
    if (!zrs_similar(p->surface, source->surface))
        return;
    zrs_sample own = p->res.y, other = source->res.y;
    double back = zrs_jacobian(own, source->surface.pos);
    double forward = zrs_jacobian(other, p->surface.pos);
    if (trace && back && !trace(context, source->surface.pos, own.sample_pos))
        back = 0;
    if (trace && forward && !trace(context, p->surface.pos, other.sample_pos))
        forward = 0;
    double cross = zrs_gi_target(source->surface, own);
    other.visible_pos = p->surface.pos;
    zrs_pair(&p->res, &source->res, other, cross, back,
             zrs_gi_target(p->surface, other), forward, u);
}
