/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zparallax/zparallax.h"
#include <math.h>
#include <stdint.h>

static double maximum(double a, double b) { return a > b ? a : b; }
static double minimum(double a, double b) { return a < b ? a : b; }
static bool unit(double x) { return x >= 0 && x <= 1; }
static bool inside(zp_uv p) { return unit(p.u) && unit(p.v); }
static bool parameter(double x) { return x >= 0 && x <= 1e12; }

static bool separate(zp_map m, const void *out, size_t stride, size_t count)
{
    if (!m.data || !out || m.width < 2 || m.height < 2 ||
        m.width > SIZE_MAX / m.height) return false;
    size_t n = m.width * m.height;
    if (n > m.count || n > PTRDIFF_MAX / sizeof(double) || count > PTRDIFF_MAX / stride)
        return false;
    uintptr_t a = (uintptr_t)m.data, b = (uintptr_t)out;
    size_t len = n * sizeof(double), bytes = count * stride;
    if (a > UINTPTR_MAX - len || b > UINTPTR_MAX - bytes) return false;
    return a < b ? b - a >= len : a - b >= bytes;
}

static double blend(double a, double b, double t)
{
    if (!unit(a) || !unit(b)) return NAN;
    return a + (b - a) * t;
}

static double sample(zp_map m, zp_uv p)
{
    double u = p.u * (m.width - 1), v = p.v * (m.height - 1);
    size_t x = (size_t)u, y = (size_t)v;
    if (x >= m.width - 1) x = m.width - 2;
    if (y >= m.height - 1) y = m.height - 2;
    const double *a = m.data + y * m.width + x, *b = a + m.width;
    return blend(blend(a[0], a[1], u-x), blend(b[0], b[1], u-x), v-y);
}

static bool finite3(zp_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool slope(zp_vec v, double scale, zp_uv *s)
{
    if (!finite3(v) || v.z <= 0 || !parameter(scale)) return false;
    double d = maximum(v.z, maximum(fabs(v.x), fabs(v.y)));
    double factor = scale / maximum(v.z/d, 1e-12);
    *s = (zp_uv){v.x/d * factor, v.y/d * factor};
    return true;
}

static double limit(double x, double s)
{
    if (s > x) return x/s;
    if (-s > 1-x) return (1-x)/-s;
    return 1;
}

typedef struct { zp_map map; zp_uv start, shift; double bend, bottom; } ray;

static zp_hit point(ray r, double t)
{
    double u = r.start.u - r.shift.u*t, v = r.start.v - r.shift.v*t;
    return (zp_hit){{minimum(1, maximum(0,u)), minimum(1, maximum(0,v))},
                    t == r.bottom ? 1 : minimum(1, t * (1 - r.bend*t))};
}

static double residual(ray r, double t)
{
    zp_hit h = point(r,t);
    return h.depth - (1 - sample(r.map,h.uv));
}

static zp_result refine(ray r, zp_trace cfg, double lo, double hi, zp_hit *out)
{
    double a = residual(r,lo), b = residual(r,hi);
    for (unsigned i = 0; i < cfg.refinements && b > 0; ++i) {
        double w = cfg.binary ? 0.5 : -a/(b-a);
        double t = lo + (hi-lo)*w;
        if (t <= lo || t >= hi) t = (lo+hi)*0.5;
        double f = residual(r,t);
        if (!isfinite(f)) return ZP_INVALID;
        if (fabs(f) <= 2e-16) { hi = t; b = 0; break; }
        if (f < 0) { lo = t; a = f; }
        else { hi = t; b = f; }
    }
    if (!cfg.binary && cfg.refinements && -a < b) hi = lo;
    *out = point(r,hi);
    return ZP_HIT;
}

zp_result zp_parallax(zp_map m, zp_uv p, zp_vec view, zp_trace c, zp_hit *out)
{
    ray r = {.map=m, .start=p};
    if (!separate(m,out,sizeof *out,1) || !inside(p) || !parameter(c.curvature) ||
        !c.layers || c.layers > 65536 || c.refinements > 64 ||
        !slope(view,c.scale,&r.shift)) return ZP_INVALID;
    double x = r.shift.u, y = r.shift.v;
    r.bend = c.curvature * (x*x + y*y);
    /* Stop at the bottom of the curved layer or at its tangent point. */
    double span = r.bend <= .25 ? 2/(1+sqrt(1-4*r.bend)) : .5/r.bend;
    r.bottom = r.bend <= .25 ? span : -1;
    double end = span * minimum(limit(p.u,x*span), limit(p.v,y*span));
    double prev = 0;
    for (unsigned i = 0; i <= c.layers; ++i) {
        double t = end * ((double)i/c.layers);
        double f = residual(r,t);
        if (!isfinite(f)) return ZP_INVALID;
        if (f >= 0) return refine(r,c,prev,t,out);
        prev = t;
    }
    return ZP_MISS;
}

bool zp_shadow(zp_map m, zp_hit h, zp_vec light, double scale,
               double softness, unsigned steps, double *out)
{
    zp_uv s;
    if (!separate(m,out,sizeof *out,1) || !inside(h.uv) || !unit(h.depth) ||
        !parameter(softness) || !steps || steps > 65536 ||
        !slope(light,scale,&s)) return false;
    double end = minimum(h.depth, minimum(limit(h.uv.u,-s.u), limit(h.uv.v,-s.v)));
    double vis = 1;
    for (unsigned i = 1; i <= steps && end > 0; ++i) {
        double t = end * ((double)i/steps);
        zp_uv p = {h.uv.u+s.u*t, h.uv.v+s.v*t};
        if (!inside(p)) break;
        double height = sample(m,p);
        if (!unit(height)) return false;
        double excess = h.depth - (1-height) - t;
        if (excess <= 0) continue;
        if (excess >= softness*t) { vis = 0; break; }
        vis = minimum(vis,1-excess/(softness*t));
    }
    *out = vis;
    return true;
}

static zp_vec mul(zp_vec a, double k) { return (zp_vec){a.x*k,a.y*k,a.z*k}; }
static zp_vec add(zp_vec a, zp_vec b) { return (zp_vec){a.x+b.x,a.y+b.y,a.z+b.z}; }
static double dot(zp_vec a, zp_vec b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static zp_vec cross(zp_vec a, zp_vec b)
{
    return (zp_vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}

static bool normalize(zp_vec a, zp_vec *out)
{
    double d = maximum(fabs(a.x),maximum(fabs(a.y),fabs(a.z)));
    if (!finite3(a) || d == 0) return false;
    zp_vec v = {a.x/d,a.y/d,a.z/d};
    *out = mul(v,1/sqrt(dot(v,v)));
    return true;
}

static bool valid_uv_det(double det, double scale)
{
    return isfinite(det) && fabs(det) > 0.0 && scale > 0.0 &&
           isfinite(scale) && fabs(det) > 1e-12*scale;
}

bool zp_basis(zp_vec x, zp_vec y, zp_uv a, zp_uv b, zp_vec normal, zp_frame *out)
{
    double det = a.u*b.v-a.v*b.u;
    double scale = hypot(a.u,a.v)*hypot(b.u,b.v);
    zp_frame f;
    if (!out || !valid_uv_det(det,scale) || !normalize(normal,&f.n)) return false;
    double sign = det < 0 ? -1 : 1;
    zp_vec t = mul(add(mul(x,b.v),mul(y,-a.v)),sign);
    zp_vec v = mul(add(mul(y,a.u),mul(x,-b.u)),sign);
    if (!normalize(t,&t) || !normalize(v,&v)) return false;
    /* Unit input makes the first residual relative to the raw tangent.
       Reproject after normalization to remove amplified roundoff. */
    for (int pass = 0; pass < 2; ++pass) {
        t = add(t,mul(f.n,-dot(f.n,t)));
        if (dot(t,t) <= 1e-24 || !normalize(t,&t)) return false;
    }
    f.t = t;
    if (!normalize(cross(f.n,f.t),&f.b)) return false;
    double orientation = dot(f.b,v);
    if (fabs(orientation) < 1e-14) return false;
    f.sign = orientation < 0 ? -1 : 1;
    f.b = mul(f.b,f.sign);
    *out = f;
    return true;
}

bool zp_perturb(zp_frame f, zp_vec local, zp_vec *out)
{
    if (!out || !normalize(local,&local)) return false;
    return normalize(add(add(mul(f.t,local.x),mul(f.b,local.y)),mul(f.n,local.z)),out);
}

static double derivative(const double *p, size_t i, size_t n, size_t step,
                         size_t j, size_t rows, size_t pitch, zp_filter filter)
{
    size_t l = i ? step : 0, r = i+1 < n ? step : 0;
    const double *a = p-l, *b = p+r;
    double diff = *b - *a;
    if (filter == ZP_SOBEL) {
        size_t up = j ? pitch : 0, down = j+1 < rows ? pitch : 0;
        diff = (2*diff + (*(b-up)-*(a-up)) + (b[down]-a[down]))*0.25;
    }
    return diff*(n-1)/((l+r)/step);
}

bool zp_normals(zp_map m, double scale, zp_filter filter, zp_vec *out, size_t capacity)
{
    size_t w = m.width, h = m.height;
    if (!separate(m,out,sizeof *out,w*h) || capacity < w*h || !parameter(scale) ||
        (filter != ZP_CENTRAL && filter != ZP_SOBEL)) return false;
    for (size_t i = 0; i < w*h; ++i)
        if (!unit(m.data[i])) return false;
    for (size_t y = 0; y < h; ++y) {
        for (size_t x = 0; x < w; ++x) {
            const double *p = m.data + y*w+x;
            double u = derivative(p,x,w,1,y,h,w,filter);
            double v = derivative(p,y,h,w,x,w,1,filter);
            normalize((zp_vec){-scale*u,-scale*v,1},out+y*w+x);
        }
    }
    return true;
}
