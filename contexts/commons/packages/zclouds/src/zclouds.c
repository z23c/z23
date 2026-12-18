/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zclouds/zclouds.h"
#include <math.h>

typedef zclouds_vec vec;

zclouds_scene zclouds_default(void)
{
    return (zclouds_scene){
        .shell = {6371000,6372500,6375500}, .sun = {0.6,0.8,0},
        .scatter = {{0.8,-0.3,0.85},0.5,0.5,0.5,4},
        .period = 12000, .coverage = 0.72, .erosion = 0.25,
        .extinction = 0.003, .albedo = 0.98, .sunlight = 10,
        .cone = 0.08, .powder = 0.6, .seed = 42,
        .type = ZC_CUMULUS, .steps = 24, .light_steps = 6
    };
}

static double dot(vec a, vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static vec advance(vec p, vec d, double t)
{
    return (vec){p.x+t*d.x,p.y+t*d.y,p.z+t*d.z};
}

static vec unit(vec v)
{
    return advance((vec){0},v,1/sqrt(dot(v,v)));
}

static bool bounded(vec p)
{
    return fabs(p.x) <= 1e12 && fabs(p.y) <= 1e12 && fabs(p.z) <= 1e12;
}

static bool direction(vec d)
{
    return bounded(d) && dot(d,d) >= 1e-24;
}

static bool valid_shell(zclouds_shell s)
{
    return s.ground > 0 && s.ground < s.base && s.base < s.top && s.top <= 1e10;
}

static void append(zclouds_path *p, double lo, double hi)
{
    lo = fmax(0,lo);
    if (hi > lo) p->spans[p->count++] = (zclouds_span){lo,hi};
}

zclouds_path zclouds_intersect(zclouds_shell s, zclouds_ray ray)
{
    vec o = ray.origin;
    if (!valid_shell(s) || !bounded(o) || !direction(ray.direction) ||
        sqrt(dot(o,o)) < s.ground) return (zclouds_path){.count = -1};
    vec d = unit(ray.direction), normal = cross(o,d);
    double mid = -dot(o,d), impact = sqrt(dot(normal,normal));
    zclouds_path p = {0};
    if (impact >= s.top) return p;
    double outer = sqrt((s.top-impact)*(s.top+impact));
    if (impact >= s.base) {
        append(&p,mid-outer,mid+outer);
        return p;
    }
    double inner = sqrt((s.base-impact)*(s.base+impact));
    append(&p,mid-outer,mid-inner);
    p.blocked = mid > 0 && impact < s.ground;
    if (!p.blocked) append(&p,mid+inner,mid+outer);
    return p;
}

static bool fraction(double x)
{
    return x >= 0 && x <= 1;
}

static double lobe(double mu, double g)
{
    double t = 1-fabs(g);
    double q = t*t + 2*fabs(g)*(1-(g < 0 ? -mu : mu));
    return t*(1+fabs(g))/(12.56637061435917295385*q*sqrt(q));
}

double zclouds_hg(double mu, zclouds_phase p)
{
    if (!(fabs(mu) <= 1 && fabs(p.forward) < 1 && fabs(p.backward) < 1 &&
          fraction(p.weight))) return NAN;
    return p.weight*lobe(mu,p.forward) + (1-p.weight)*lobe(mu,p.backward);
}

double zclouds_multiple(double mu, double tau, zclouds_scatter s)
{
    if (!(tau >= 0 && isfinite(tau) && fraction(s.a) && fraction(s.b) &&
          fraction(s.c) && s.octaves > 0 && s.octaves <= 32)) return NAN;
    double sum = 0, weight = 1;
    for (unsigned i = 0; i < s.octaves; ++i) {
        sum += weight*exp(-tau)*zclouds_hg(mu,s.phase);
        weight *= s.a;
        tau *= s.b;
        s.phase.forward *= s.c;
        s.phase.backward *= s.c;
    }
    return sum;
}

/* The source includes extinction, which cancels the integral's divisor. */
static void integrate(zclouds_result *r, double depth, double source)
{
    r->radiance += r->transmission*source*(-expm1(-depth));
    r->transmission *= exp(-depth);
}

static bool optics(double extinction, double albedo, double sunlight)
{
    return extinction >= 0 && extinction <= 1e12 && fraction(albedo) &&
           sunlight >= 0 && sunlight <= 1e100;
}

zclouds_result zclouds_slab(double length, double extinction, double albedo,
                            double sunlight, double phase, unsigned steps)
{
    if (!optics(extinction,albedo,sunlight) || !(length >= 0 && length <= 1e12) ||
        !(phase >= 0 && phase <= 1e100) || !steps || steps > 1048576)
        return (zclouds_result){NAN,NAN};
    zclouds_result r = {0,1};
    for (unsigned i = 0; i < steps; ++i)
        integrate(&r,extinction*length/steps,sunlight*albedo*phase);
    return r;
}

static bool valid(const zclouds_scene *s)
{
    return s && valid_shell(s->shell) && direction(s->sun) &&
        optics(s->extinction,s->albedo,s->sunlight) &&
        isfinite(zclouds_multiple(0,0,s->scatter)) &&
        fraction(s->coverage) && fraction(s->erosion) && fraction(s->cone) &&
        fraction(s->powder) && (unsigned)s->type <= ZC_ANVIL &&
        s->period >= 1e-6 && s->period <= 1e12;
}

static bool sampling(const zclouds_scene *s)
{
    return s->steps && s->steps <= 65536 && s->light_steps && s->light_steps <= 1024;
}

static double density(const zclouds_scene *s, vec p)
{
    double h = (sqrt(dot(p,p))-s->shell.base)/(s->shell.top-s->shell.base);
    vec tiles = advance((vec){0},p,1/s->period);
    return zclouds_density(tiles,h,s->type,s->coverage,s->erosion,s->seed);
}

static double light_depth(const zclouds_scene *s, vec p)
{
    vec d = unit(s->sun);
    zclouds_path path = zclouds_intersect(s->shell,(zclouds_ray){p,d});
    if (path.blocked) return INFINITY;
    vec axis = fabs(d.x) < 0.9 ? (vec){1,0,0} : (vec){0,1,0};
    vec u = unit(cross(d,axis)), v = cross(d,u);
    double tau = 0;
    for (int i = 0; i < path.count; ++i) {
        zclouds_span span = path.spans[i];
        double ds = (span.end-span.start)/s->light_steps;
        for (unsigned j = 0; j < s->light_steps; ++j) {
            double t = span.start + (j+0.5)*ds;
            double angle = j*2.399963229728653;
            double radius = s->cone*t*sqrt((j+0.5)/s->light_steps);
            vec q = advance(advance(p,d,t),u,radius*cos(angle));
            tau += ds*s->extinction*density(s,advance(q,v,radius*sin(angle)));
        }
    }
    return tau;
}

double zclouds_sun(const zclouds_scene *s, vec point)
{
    if (!valid(s) || !sampling(s) || !bounded(point) ||
        sqrt(dot(point,point)) < s->shell.ground) return NAN;
    return exp(-light_depth(s,point));
}

static double source(const zclouds_scene *s, vec p, double mu)
{
    double tau = light_depth(s,p);
    if (isinf(tau)) return 0;
    double powder = -2*expm1(-2*tau);
    double blend = s->powder*(1-mu)*0.5;
    return s->sunlight*s->albedo*zclouds_multiple(mu,tau,s->scatter)*
           (1 + blend*(powder-1));
}

static zclouds_result march(const zclouds_scene *s, zclouds_ray ray)
{
    zclouds_result r = {0,1};
    zclouds_path path = zclouds_intersect(s->shell,ray);
    vec d = unit(ray.direction);
    double mu = fmin(1,fmax(-1,dot(d,unit(s->sun))));
    for (int i = 0; i < path.count; ++i) {
        zclouds_span span = path.spans[i];
        double ds = (span.end-span.start)/s->steps;
        for (unsigned j = 0; j < s->steps; ++j) {
            vec p = advance(ray.origin,d,span.start+(j+0.5)*ds);
            double depth = density(s,p)*s->extinction*ds;
            if (depth > 0) integrate(&r,depth,source(s,p,mu));
            if (r.transmission == 0) return r;
        }
    }
    return r;
}

static bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return n > UINTPTR_MAX-x || m > UINTPTR_MAX-y || (x < y+m && y < x+n);
}

bool zclouds_render(const zclouds_scene *s, const zclouds_ray *rays,
                    size_t count, zclouds_result *out, size_t capacity)
{
    if (!valid(s) || !sampling(s) || !rays || !out || !count || count > capacity ||
        count > SIZE_MAX/sizeof(*rays) || capacity > SIZE_MAX/sizeof(*out)) return false;
    size_t bytes = count*sizeof(*out);
    if (overlaps(out,bytes,s,sizeof(*s)) ||
        overlaps(out,bytes,rays,count*sizeof(*rays))) return false;
    for (size_t i = 0; i < count; ++i)
        if (zclouds_intersect(s->shell,rays[i]).count < 0) return false;
    for (size_t i = 0; i < count; ++i) out[i] = march(s,rays[i]);
    return true;
}
