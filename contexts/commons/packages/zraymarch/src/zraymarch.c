/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zraymarch/zraymarch.h"
#include <math.h>
#include <stdint.h>

static bool valid(double x)
{
    return fabs(x) <= 1e70;
}

static bool finite3(zr_vec p)
{
    return valid(p.x) && valid(p.y) && valid(p.z);
}

static zr_vec advance(zr_vec p, zr_vec d, double t)
{
    return (zr_vec){p.x + d.x*t, p.y + d.y*t, p.z + d.z*t};
}

static double length(zr_vec p)
{
    return hypot(hypot(p.x, p.z), p.y);
}

static zr_vec unit(zr_vec p)
{
    double scale = fmax(fabs(p.x), fmax(fabs(p.y), fabs(p.z)));
    if (scale > 0 && scale < 1e-70) p = (zr_vec){p.x/scale, p.y/scale, p.z/scale};
    double n = length(p);
    if (!(n > 0 && isfinite(n))) return (zr_vec){NAN, NAN, NAN};
    return (zr_vec){p.x/n, p.y/n, p.z/n};
}

static void rotate(double *a, double *b, double angle)
{
    double c = cos(angle), s = sin(angle), x = *a;
    *a = x*c + *b*s;
    *b = *b*c - x*s;
}

static double box(zr_vec p, zr_vec e)
{
    if (!finite3(e) || fmin(e.x, fmin(e.y, e.z)) <= 0) return NAN;
    double x = fabs(p.x)-e.x, y = fabs(p.y)-e.y, z = fabs(p.z)-e.z;
    double interior = fmin(0, fmax(x, fmax(y, z)));
    return interior + length((zr_vec){fmax(x,0), fmax(y,0), fmax(z,0)});
}

static double local(zr_shape s, zr_vec p)
{
    double r = s.radius, h = s.extent.y;
    if (!valid(r) || r < 0 || !finite3(s.extent)) return NAN;
    double radial = hypot(p.x, p.z);
    switch (s.kind) {
    case ZR_SPHERE: return length(p)-r;
    case ZR_BOX: return box(p, s.extent)-r;
    case ZR_CAPSULE: return h >= 0 ? hypot(radial, fmax(0, fabs(p.y)-h))-r : NAN;
    case ZR_TORUS: return s.extent.x >= r ? hypot(radial-s.extent.x, p.y)-r : NAN;
    case ZR_CYLINDER: {
        double x = radial-r, y = fabs(p.y)-h;
        if (h <= 0) return NAN;
        return hypot(fmax(x,0), fmax(y,0)) + fmin(0, fmax(x,y));
    }
    case ZR_PLANE: return p.y;
    default: return NAN;
    }
}

double zr_sdf(zr_shape s, zr_vec p)
{
    if (!finite3(p) || !finite3(s.center) || !finite3(s.angles)) return NAN;
    if (!valid(s.scale) || s.scale < 1e-70) return NAN;
    p = advance(p, s.center, -1);
    rotate(&p.x, &p.y, s.angles.z);
    rotate(&p.z, &p.x, s.angles.y);
    rotate(&p.y, &p.z, s.angles.x);
    p = (zr_vec){p.x/s.scale, p.y/s.scale, p.z/s.scale};
    return s.scale * local(s, p);
}

static zr_blend minimum(double a, double b, zr_curve curve, double width)
{
    double gap = fabs(a-b), m = fmin(a,b);
    if (width == 0) return (zr_blend){m, a == b ? 0.5 : (double)(a < b)};
    double w, correction;
    if (curve == ZR_POLY) {
        w = gap >= width ? 0 : 0.5*(1-gap/width);
        correction = width*w*w;
    } else {
        double e = gap > 750*width ? 0 : exp(-gap/width);
        w = e/(1+e);
        correction = width*log1p(e);
    }
    return (zr_blend){m-correction, a < b ? 1-w : w};
}

zr_blend zr_csg(double a, double b, zr_op op, zr_curve curve, double width)
{
    if (!valid(a) || !valid(b) || !valid(width) || width < 0 ||
        (unsigned)op > ZR_SUBTRACTION || (unsigned)curve > ZR_EXP)
        return (zr_blend){NAN, NAN};
    if (op == ZR_UNION) return minimum(a,b,curve,width);
    zr_blend result = minimum(-a, op == ZR_SUBTRACTION ? b : -b, curve,width);
    result.distance = -result.distance;
    return result;
}

static bool prepare(zr_scene s, zr_ray *r)
{
    if (!s.sample || !finite3(r->origin) || !finite3(r->direction)) return false;
    if (!(r->near_t >= 0 && r->near_t <= r->far_t && valid(r->far_t))) return false;
    if (!(r->epsilon > 0 && valid(r->epsilon) && r->budget)) return false;
    r->direction = unit(r->direction);
    return finite3(r->direction);
}

zr_hit zr_trace(zr_scene s, zr_ray r, double omega)
{
    if (!prepare(s,&r) || !(omega >= 1 && omega < 2)) return (zr_hit){0};
    zr_hit hit = {.status=ZR_LIMIT, .t=r.near_t};
    double safe = 0, extra = 0;
    while (hit.samples < r.budget) {
        hit.point = advance(r.origin,r.direction,hit.t);
        double d = s.sample(s.context,hit.point);
        ++hit.samples;
        if (!valid(d)) return (zr_hit){0};
        /* The new empty sphere must cover the excess before accepting a hit. */
        if (extra > 0 && d <= extra) {
            ++hit.fallbacks;
            hit.t = safe;
            omega = 1;
            extra = 0;
            continue;
        }
        if (d <= r.epsilon) {
            hit.status = ZR_HIT;
            return hit;
        }
        safe = hit.t+d;
        if (safe > r.far_t) {
            hit.status = ZR_MISS;
            return hit;
        }
        double next = fmin(r.far_t, hit.t+omega*d);
        if (next <= hit.t) break;
        extra = next-safe;
        hit.t = next;
    }
    hit.point = advance(r.origin,r.direction,hit.t);
    return hit;
}

zr_vec zr_normal(zr_scene s, zr_vec p, double delta)
{
    const zr_vec tap[] = {{1,-1,-1},{-1,-1,1},{-1,1,-1},{1,1,1}};
    zr_vec bad = {NAN,NAN,NAN}, g = {0};
    if (!s.sample || !finite3(p) || !valid(delta) || delta <= 0) return bad;
    for (unsigned i = 0; i < 4; ++i) {
        double d = s.sample(s.context,advance(p,tap[i],delta));
        if (!valid(d)) return bad;
        g = advance(g,tap[i],d);
    }
    return unit(g);
}

double zr_shadow(zr_scene s, zr_ray r, double sharpness)
{
    if (!prepare(s,&r) || !valid(sharpness) || sharpness <= 0) return NAN;
    double visibility = 1, previous = 0, t = r.near_t;
    for (unsigned i = 0; i < r.budget; ++i) {
        double d = s.sample(s.context,advance(r.origin,r.direction,t));
        if (!valid(d)) return NAN;
        if (d <= r.epsilon) return 0;
        double y = previous && d < sqrt(2.0)*previous
                   ? d*(0.5*(d/previous)) : 0;
        double chord = d*sqrt((1-y/d)*(1+y/d));
        double base = fmax(r.epsilon,t-y);
        if (sharpness*chord < base) visibility = fmin(visibility,sharpness*chord/base);
        if (t+d > r.far_t) return visibility;
        previous = d;
        t += d;
    }
    return NAN;
}

double zr_ao(zr_scene s, zr_vec p, zr_vec n, double spacing, unsigned taps)
{
    if (!s.sample || !finite3(p) || !finite3(n) || !taps) return NAN;
    n = unit(n);
    if (!finite3(n) || !valid(spacing) || spacing < 1e-70) return NAN;
    double sum = 0;
    for (unsigned i = 0; i < taps; ++i) {
        double t = spacing*(i+1);
        double d = s.sample(s.context,advance(p,n,t));
        if (!valid(d)) return NAN;
        sum += fmin(1,fmax(0,d/t));
    }
    return sum/taps;
}

bool zr_batch(zr_scene s, const zr_vec *p, size_t count, double *out, size_t capacity)
{
    if (!s.sample || !p || !out || count > capacity || count > SIZE_MAX/sizeof(*p))
        return false;
    uintptr_t a = (uintptr_t)p, b = (uintptr_t)out;
    if (a <= b ? b-a < count*sizeof(*p) : a-b < count*sizeof(*out)) return false;
    for (size_t i = 0; i < count; ++i) {
        if (!finite3(p[i])) return false;
        double d = s.sample(s.context,p[i]);
        if (!valid(d)) return false;
        out[i] = d;
    }
    return true;
}
