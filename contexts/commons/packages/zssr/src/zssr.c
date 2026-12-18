/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zssr/zssr.h"
#include <math.h>
#include <stdint.h>
#include <string.h>

typedef zssr_vec vec;
typedef struct { size_t w, h, offset; } level;

static bool range(double x)
{
    return x >= 0 && x <= 1;
}

static bool bounded(vec a)
{
    return fabs(a.x) <= 1e12 && fabs(a.y) <= 1e12 && fabs(a.z) <= 1e12;
}

static vec add(vec a, vec b, double t)
{
    return (vec){a.x+t*b.x, a.y+t*b.y, a.z+t*b.z};
}

static vec unit(vec v)
{
    double n = hypot(hypot(v.x, v.y), v.z);
    return n > 0 ? (vec){v.x/n, v.y/n, v.z/n} : (vec){0};
}

static vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static size_t layout(size_t w, size_t h, level *levels, unsigned *top)
{
    if (!w || !h || w > UINT32_MAX || h > UINT32_MAX) return 0;
    size_t total = 0;
    for (unsigned i = 0; ; ++i) {
        if (w > (SIZE_MAX / sizeof(double) - total) / h) return 0;
        levels[i] = (level){w,h,total};
        total += w*h;
        if (w == 1 && h == 1) {
            *top = i;
            return total;
        }
        w = w/2 + w%2;
        h = h/2 + h%2;
    }
}

size_t zssr_size(size_t w, size_t h)
{
    level levels[33];
    unsigned top;
    return layout(w,h,levels,&top);
}

static bool storage(zssr_map m, size_t n)
{
    return n && m.data && m.capacity >= n &&
           (uintptr_t)m.data <= UINTPTR_MAX - n*sizeof(double);
}

static double reduce(zssr_map m, level src, size_t x, size_t y)
{
    double best = m.reversed ? 0 : 1;
    for (size_t j = y; j < y+2 && j < src.h; ++j)
        for (size_t i = x; i < x+2 && i < src.w; ++i) {
            double z = m.data[src.offset + j*src.w + i];
            best = m.reversed ? fmax(z,best) : fmin(z,best);
        }
    return best;
}

bool zssr_build(zssr_map m, const double *depth, size_t count)
{
    level levels[33];
    unsigned top;
    size_t n = layout(m.width,m.height,levels,&top);
    if (!storage(m,n) || !depth || count < m.width*m.height) return false;
    size_t pixels = m.width*m.height, bytes = pixels*sizeof(double);
    uintptr_t a = (uintptr_t)m.data, b = (uintptr_t)depth;
    if (b > UINTPTR_MAX-bytes || (a < b+bytes && b < a+n*sizeof(double))) return false;
    for (size_t i = 0; i < pixels; ++i)
        if (!range(depth[i])) return false;
    memcpy(m.data,depth,bytes);
    for (unsigned k = 1; k <= top; ++k) {
        level dst = levels[k];
        for (size_t y = 0; y < dst.h; ++y)
            for (size_t x = 0; x < dst.w; ++x)
                m.data[dst.offset+y*dst.w+x] = reduce(m,levels[k-1],2*x,2*y);
    }
    return true;
}

zssr_sample zssr_ggx(vec view, double alpha, double u, double v)
{
    if (!bounded(view) || !(view.z > 0) || !range(alpha) ||
        !range(u) || !range(v) || u == 1 || v == 1) return (zssr_sample){0};
    vec eye = unit(view);
    vec axis = unit((vec){alpha*eye.x,alpha*eye.y,eye.z});
    vec t = {1,0,0};
    if (axis.x || axis.y) t = unit((vec){-axis.y,axis.x,0});
    double phi = 6.2831853071795864769*v;
    double x = sqrt(u)*cos(phi), y = sqrt(u)*sin(phi);
    double s = 0.5*(1+axis.z);
    y = (1-s)*sqrt(fmax(0,1-x*x)) + s*y;
    vec h = add(add((vec){0},t,x),cross(axis,t),y);
    h = add(h,axis,sqrt(fmax(0,1-x*x-y*y)));
    h = alpha == 0 ? (vec){0,0,1} : unit((vec){alpha*h.x,alpha*h.y,fmax(0,h.z)});
    double d = eye.x*h.x + eye.y*h.y + eye.z*h.z;
    vec r = add((vec){2*d*h.x,2*d*h.y,2*d*h.z},eye,-1);
    vec reflected = r;
    r.z = fmax(r.z,1e-12);
    return (zssr_sample){true,h,reflected,unit(r)};
}

static double exit_time(double p, double d, double lo, double hi)
{
    if (d == 0) return INFINITY;
    return ((d > 0 ? hi : lo)-p)/d;
}

vec zssr_parallax(vec p, vec d, vec c, vec e)
{
    if (!bounded(p) || !bounded(d) || !bounded(c) || !bounded(e)) return (vec){0};
    p = add(p,c,-1);
    if (fabs(p.x) >= e.x || fabs(p.y) >= e.y || fabs(p.z) >= e.z) return (vec){0};
    d = unit(d);
    double t = fmin(exit_time(p.x,d.x,-e.x,e.x),exit_time(p.y,d.y,-e.y,e.y));
    t = fmin(t,exit_time(p.z,d.z,-e.z,e.z));
    return isfinite(t) ? unit(add(p,d,t)) : (vec){0};
}

vec zssr_blend(vec a, vec b, double weight)
{
    if (!range(weight) || !bounded(a) || !bounded(b)) return (vec){0};
    return add(add((vec){0},a,weight),b,1-weight);
}

static bool valid_ray(zssr_map m, zssr_ray r)
{
    vec p = r.start;
    return bounded(r.end) && p.x >= 0 && p.x < m.width && p.y >= 0 &&
           p.y < m.height && range(p.z) && range(r.alpha) && range(r.thickness) &&
           r.fade_pixels > 0 && isfinite(r.fade_pixels) && r.budget;
}

/* Compare crossing times to resolve rounding at shared boundaries. */
static double pixel(double p, double d, double t)
{
    double i = floor(fma(t,d,p));
    if (d > 0) {
        if ((i-p)/d > t) return i-1;
        if ((i+1-p)/d <= t) return i+1;
    } else if (d < 0) {
        if ((i-p)/d <= t) return i-1;
        if ((i+1-p)/d > t) return i+1;
    }
    return i;
}

static double confidence(zssr_map m, zssr_ray r, vec p)
{
    double edge = fmin(fmin(p.x,m.width-p.x),fmin(p.y,m.height-p.y));
    double u = fmin(1,fmax(0,edge/r.fade_pixels));
    double cone = r.alpha*hypot(p.x-r.start.x,p.y-r.start.y);
    return u*u*(3-2*u)/(1+cone);
}

/* Depth is affine on the projected segment. Refine a front crossing by secant. */
static bool surface(double a, double b, double sign, double z, double thick,
                    double *fraction)
{
    double entry = sign*(a-z), leave = sign*(b-z);
    if (entry > thick || fmax(entry,leave) < 0) return false;
    *fraction = entry < 0 ? -entry/(leave-entry) : 0;
    return true;
}

static double boundary(vec p, vec d, size_t x, size_t y, double side)
{
    double tx = exit_time(p.x,d.x,x*side,(x+1)*side);
    double ty = exit_time(p.y,d.y,y*side,(y+1)*side);
    return fmin(tx,ty);
}

static bool inside(zssr_map m, double x, double y)
{
    return x >= 0 && x < m.width && y >= 0 && y < m.height;
}

static bool possible(double a, double b, double z, double sign)
{
    if (z == (sign < 0 ? 0 : 1)) return false;
    return fmax(sign*a,sign*b) >= sign*z;
}

zssr_result zssr_trace(zssr_map m, zssr_ray r)
{
    level levels[33];
    unsigned top;
    size_t n = layout(m.width,m.height,levels,&top);
    if (!storage(m,n) || !valid_ray(m,r)) return (zssr_result){0};
    vec p = r.start, d = add(r.end,p,-1);
    double end = fmin(1,exit_time(p.z,d.z,0,1));
    end = fmin(end,exit_time(p.x,d.x,0,m.width));
    end = fmin(end,exit_time(p.y,d.y,0,m.height));
    double sign = m.reversed ? -1 : 1;
    zssr_result out = {.valid=true};
    if (r.linear) top = 0;
    unsigned k = top;
    double t = 0;
    while (t < end && out.steps < r.budget) {
        double i = pixel(p.x,d.x,t), j = pixel(p.y,d.y,t);
        if (!inside(m,i,j)) break;
        size_t x = (size_t)i >> k, y = (size_t)j >> k;
        double next = fmin(end,boundary(p,d,x,y,ldexp(1,k)));
        size_t index = levels[k].offset + y*levels[k].w + x;
        double z = m.data[index];
        if (!range(z) || next <= t) return (zssr_result){0};
        ++out.steps;
        double a = fma(t,d.z,p.z), b = fma(next,d.z,p.z);
        if (possible(a,b,z,sign)) {
            if (k) {
                --k;
                continue;
            }
            double f;
            if (surface(a,b,sign,z,r.thickness,&f)) {
                out.hit = true;
                out.pixel = index;
                out.point = add(p,d,t+f*(next-t));
                out.confidence = confidence(m,r,out.point);
                return out;
            }
        }
        t = next;
        if (k < top) ++k;
    }
    return out;
}
