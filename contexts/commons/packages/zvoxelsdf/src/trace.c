/* Copyright 2026 Rhett Creighton.
 * Bounded surface tracing and visibility queries. */
#include "zvoxelsdf/zvoxelsdf.h"
#include <math.h>

static zv_vec unit(zv_vec v)
{
    double scale = fmax(fabs(v.x),fmax(fabs(v.y),fabs(v.z)));
    if (!isfinite(scale) || !scale) return (zv_vec){NAN,NAN,NAN};
    v = (zv_vec){v.x/scale,v.y/scale,v.z/scale};
    double len = hypot(hypot(v.x,v.y),v.z);
    if (!isfinite(len) || len == 0) return (zv_vec){NAN,NAN,NAN};
    return (zv_vec){v.x/len,v.y/len,v.z/len};
}

static zv_vec advance(zv_vec p, zv_vec v, double t)
{
    return (zv_vec){p.x+t*v.x,p.y+t*v.y,p.z+t*v.z};
}

static bool clip(double p, double v, double high, zv_ray *r)
{
    if (!isfinite(p)) return false;
    if (v == 0) return p >= 0 && p <= high;
    double a = -p/v, b = (high-p)/v;
    r->start = fmax(r->start,fmin(a,b));
    r->end = fmin(r->end,fmax(a,b));
    return r->start <= r->end;
}

static bool valid(const zv_grid *g, zv_ray r)
{
    return g && g->spec.field && isfinite(r.start) && r.start >= 0 &&
           isfinite(r.end) && r.end >= r.start && isfinite(r.epsilon) &&
           r.epsilon > 0 && r.steps && r.steps <= 1000000 &&
           isfinite(r.direction.x) && isfinite(r.origin.x) &&
           isfinite(r.origin.y) && isfinite(r.origin.z);
}

static size_t cell(double p, double v)
{
    size_t i = (size_t)p/8;
    return i > 0 && v < 0 && p == 8*i ? i-1 : i;
}

static double exit_at(double p, double v, size_t i)
{
    if (v == 0) return INFINITY;
    return (8.0*(i+(v>0))-p)/v;
}

static double skip(const zv_spec *s, zv_vec p, zv_vec v)
{
    size_t x = cell(p.x,v.x), y = cell(p.y,v.y), z = cell(p.z,v.z);
    if (s->pages[x+s->nx*(y+s->ny*z)]) return 0;
    return fmin(exit_at(p.x,v.x,x),fmin(exit_at(p.y,v.y,y),exit_at(p.z,v.z,z)));
}

static double cone(double t, double h, double prev, double sharpness)
{
    if (t == 0) return 1;
    double ratio = fmin(1,0.5*h/prev);
    double side = h*sqrt(1-ratio*ratio);
    return fmin(1,sharpness*side/fmax(t-h*ratio,1e-15));
}

static zv_vec bounded(const zv_spec *s, zv_vec p)
{
    return (zv_vec){fmax(0,fmin(p.x,8*s->nx-1)),
                    fmax(0,fmin(p.y,8*s->ny-1)),
                    fmax(0,fmin(p.z,8*s->nz-1))};
}

static bool interval(const zv_spec *s, zv_ray *r)
{
    zv_vec p = r->origin, v = r->direction;
    return clip(p.x,v.x,8*s->nx-1,r) && clip(p.y,v.y,8*s->ny-1,r) &&
           clip(p.z,v.z,8*s->nz-1,r);
}

static double stride(const zv_grid *g, zv_vec q, zv_ray r, bool shadow, double remaining)
{
    const zv_spec *s = &g->spec;
    if (!shadow && r.epsilon <= s->lipschitz) {
        double jump = skip(s,q,r.direction);
        if (jump > 0) return jump >= remaining ? INFINITY : jump;
    }
    double d = zv_sample(g,q);
    if (!isfinite(d)) return NAN;
    /* Each interpolated partial derivative is bounded by L. */
    if (d <= r.epsilon) return 0;
    double step = d/s->lipschitz/sqrt(3);
    return step > 0 ? step : NAN;
}

static double march(const zv_grid *g, zv_ray r, double sharpness)
{
    r.direction = unit(r.direction);
    if (!valid(g,r)) return NAN;
    const zv_spec *s = &g->spec;
    zv_vec p = r.origin, v = r.direction;
    double light = 1, prev = INFINITY;
    if (!interval(s,&r)) return sharpness ? 1 : INFINITY;
    double t = r.start;
    for (unsigned i = 0; i < r.steps; ++i) {
        zv_vec q = bounded(s,advance(p,v,t));
        double step = stride(g,q,r,sharpness > 0,r.end-t);
        if (isnan(step)) return NAN;
        if (step == 0) return sharpness ? 0 : t;
        if (sharpness) {
            light = fmin(light,cone(t,step,prev,sharpness));
            prev = step;
        }
        if (step > r.end-t) return sharpness ? light : INFINITY;
        if (t+step <= t) return NAN;
        t += step;
    }
    return NAN;
}

double zv_trace(const zv_grid *g, zv_ray r)
{
    return march(g,r,0);
}

double zv_shadow(const zv_grid *g, zv_ray r, double sharpness)
{
    if (!isfinite(sharpness) || sharpness <= 0) return NAN;
    return march(g,r,sharpness);
}

static zv_vec cross(zv_vec a, zv_vec b)
{
    return (zv_vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}

double zv_ao(const zv_grid *g, zv_vec p, zv_vec normal, double radius,
             unsigned taps)
{
    zv_vec n = unit(normal);
    if (!isfinite(n.x) || !isfinite(radius) || radius <= 0 ||
        !taps || taps > 4096 || !isfinite(zv_sample(g,p))) return NAN;
    zv_vec axis = fabs(n.z)<0.9 ? (zv_vec){0,0,1} : (zv_vec){1,0,0};
    zv_vec u = unit(cross(n,axis)), v = cross(n,u);
    double sum = 0;
    for (unsigned i = 0; i < taps; ++i) {
        double a = i*2.399963229728653;
        double z = sqrt((i+0.5)/taps), r = sqrt(1-z*z);
        double t = radius*(1+i%4)/4;
        zv_vec q = advance(p,n,t*z);
        q = advance(advance(q,u,t*r*cos(a)),v,t*r*sin(a));
        double d = zv_sample(g,q);
        if (!isfinite(d)) return NAN;
        sum += fmax(0,fmin(1,d/(t*z)));
    }
    return sum/taps;
}
