/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvolcloud/zvolcloud.h"
#include <math.h>

static const double pi = 3.14159265358979323846;

static double dot(zvc_vec a, zvc_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zvc_vec offset(zvc_vec p, zvc_vec d, double t)
{
    return (zvc_vec){p.x + t*d.x, p.y + t*d.y, p.z + t*d.z};
}

static bool bounded(zvc_vec v, double limit)
{
    return fabs(v.x) <= limit && fabs(v.y) <= limit && fabs(v.z) <= limit;
}

static bool unit(zvc_vec v)
{
    return bounded(v, 1.000001) && fabs(dot(v,v) - 1) < 1e-9;
}

static bool valid(zvc_field f)
{
    return (unsigned)f.shape <= ZVC_UNIFORM && f.density >= 0 && f.density <= 1
        && f.extinction >= 0 && f.extinction <= 1e6;
}

static double saturate(double x)
{
    return fmin(1, fmax(0, x));
}

static uint32_t hash_cell(int x, int y, int z, uint32_t seed)
{
    uint32_t h = seed ^ (uint32_t)x * 0x8da6b343u ^ (uint32_t)y * 0xd8163841u
                      ^ (uint32_t)z * 0xcb1ab31fu;
    h = (h ^ (h >> 16)) * 0x7feb352du;
    h = (h ^ (h >> 15)) * 0x846ca68bu;
    return h ^ (h >> 16);
}

static double feature(unsigned h)
{
    return ((h & 1023u) + 0.5) / 1024;
}

/* Nearest feature distance capped at one cell. */
static double worley(zvc_vec p, uint32_t seed)
{
    int x = (int)floor(p.x), y = (int)floor(p.y), z = (int)floor(p.z);
    double best = 1;
    for (int i = x-1; i <= x+1; ++i)
        for (int j = y-1; j <= y+1; ++j)
            for (int k = z-1; k <= z+1; ++k) {
                uint32_t h = hash_cell(i,j,k,seed);
                zvc_vec d = {i + feature(h) - p.x, j + feature(h >> 10) - p.y,
                             k + feature(h >> 20) - p.z};
                best = fmin(best, dot(d,d));
            }
    return 1 - sqrt(best);
}

static double fade(double t)
{
    return t*t*t*(t*(6*t-15)+10);
}

static double perlin(zvc_vec p, uint32_t seed)
{
    static const zvc_vec gradients[] = {
        {1,1,0},{-1,1,0},{1,-1,0},{-1,-1,0},
        {1,0,1},{-1,0,1},{1,0,-1},{-1,0,-1},
        {0,1,1},{0,-1,1},{0,1,-1},{0,-1,-1}
    };
    int x = (int)floor(p.x), y = (int)floor(p.y), z = (int)floor(p.z);
    double u = fade(p.x-x), v = fade(p.y-y), w = fade(p.z-z);
    double sum = 0;
    for (int n = 0; n < 8; ++n) {
        int i = x+(n&1), j = y+((n>>1)&1), k = z+(n>>2);
        zvc_vec d = {p.x-i,p.y-j,p.z-k};
        double weight = (n&1 ? u : 1-u)*(n&2 ? v : 1-v)*(n&4 ? w : 1-w);
        sum += weight * dot(d, gradients[hash_cell(i,j,k,seed)%12]);
    }
    return sum;
}

static double profile(zvc_shape shape, double y)
{
    static const double heights[][4] = {
        {0.05,0.10,0.18,0.28}, {0.08,0.20,0.38,0.72}, {0.04,0.16,0.82,1}
    };
    const double *h = heights[shape];
    return fade(saturate((y-h[0])/(h[1]-h[0]))) *
           fade(saturate((h[3]-y)/(h[3]-h[2])));
}

static double sample_field(zvc_field f, zvc_vec p)
{
    if (f.shape == ZVC_UNIFORM) return f.density;
    double height = profile(f.shape,p.y);
    if (height == 0) return 0;
    double sum = 0, weight = 8;
    for (unsigned i = 0; i < 4; ++i) {
        uint32_t seed = f.seed+i;
        double cells = worley(p,seed);
        sum += weight * (cells + (1-cells)*saturate(0.5+perlin(p,seed)));
        weight *= 0.5;
        p = offset(p,p,1);
    }
    double erosion = 0.15 * (1-worley(p,f.seed+4));
    return f.density * saturate((height*sum/15 - 0.38 - erosion)*2.5);
}

double zvc_density(zvc_field f, zvc_vec p)
{
    if (!valid(f) || !bounded(p,1e6)) return NAN;
    return sample_field(f,p);
}

static double hg(double mu, double g)
{
    double d = 1 + g*g - 2*g*mu;
    return (1-g*g)/(4*pi*d*sqrt(d));
}

static double lobes(double mu, double scale)
{
    return 0.8*hg(mu,0.65*scale) + 0.2*hg(mu,-0.35*scale);
}

double zvc_phase(double cosine)
{
    if (!(fabs(cosine) <= 1)) return NAN;
    return lobes(cosine,1);
}

static bool path_ok(double length, unsigned steps)
{
    return length >= 0 && length <= 1e4 && steps > 0 && steps <= 512;
}

static zvc_vec cross(zvc_vec a, zvc_vec b)
{
    return (zvc_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

typedef struct { double t[3]; } zvc_light;

/* Four slanted rays sample the cone at equal azimuth intervals. */
static zvc_light cone(zvc_field f, zvc_vec p, zvc_vec sun, double length, unsigned steps)
{
    if (length == 0) return (zvc_light){{1,1,1}};
    zvc_vec axis = fabs(sun.y) < 0.9 ? (zvc_vec){0,1,0} : (zvc_vec){1,0,0};
    zvc_vec a = cross(sun,axis), b = cross(sun,a);
    double radius = 0.05/sqrt(dot(a,a));
    double ds = length/steps;
    zvc_light light = {0};
    for (unsigned j = 0; j < 4; ++j) {
        zvc_vec d = offset(sun,j < 2 ? a : b,j%2 ? radius : -radius);
        d = offset((zvc_vec){0},d,1/sqrt(dot(d,d)));
        double tau = 0;
        for (unsigned i = 0; i < steps; ++i)
            tau += sample_field(f,offset(p,d,(i+0.5)*ds))*f.extinction*ds;
        for (unsigned order = 0; order < 3; ++order) {
            light.t[order] += 0.25 * exp(-tau);
            tau *= 0.5;
        }
    }
    return light;
}

double zvc_shadow(zvc_field f, zvc_vec p, zvc_vec sun, double length, unsigned steps)
{
    if (!valid(f) || !bounded(p,1e6) || !unit(sun) || !path_ok(length,steps))
        return NAN;
    return cone(f,p,sun,length,steps).t[0];
}

static double lighting(double mu, zvc_light light, double extinction)
{
    double sum = 0, weight = 4, scale = 1;
    for (unsigned i = 0; i < 3; ++i) {
        sum += weight * lobes(mu,scale) * light.t[i];
        scale *= 0.5;
        weight *= 0.5;
    }
    double powder = -expm1(-2*extinction*0.1);
    return powder*sum/7;
}

static void aerial(zvc_result *out, double length, double mu, double flux)
{
    static const double rayleigh[] = {0.0058,0.0135,0.0331};
    double mie = 0.004, molecular = 3*(1+mu*mu)/(16*pi);
    for (unsigned i = 0; i < 3; ++i) {
        double k = rayleigh[i]+mie;
        double air = (rayleigh[i]*molecular + mie*hg(mu,0.6))/k;
        double opacity = -expm1(-k*length);
        out->rgb[i] = out->scatter*(1-opacity) + flux*air*opacity;
    }
}

bool zvc_march(zvc_field f, zvc_ray r, zvc_result *out)
{
    if (!out || !valid(f) || !bounded(r.origin,1e6) || !unit(r.view) || !unit(r.sun)
        || !path_ok(r.length,r.steps) || !path_ok(r.shadow_length,r.shadow_steps)
        || !(r.flux >= 0 && r.flux <= 1e12)) return false;
    double mu = fmax(-1,fmin(1,dot(r.view,r.sun)));
    double ds = r.length/r.steps, t = 1, scatter = 0;
    for (unsigned i = 0; i < r.steps; ++i) {
        zvc_vec p = offset(r.origin,r.view,(i+0.5)*ds);
        double k = f.extinction * sample_field(f,p);
        if (k == 0) continue;
        zvc_light light = cone(f,p,r.sun,r.shadow_length,r.shadow_steps);
        scatter += t * -expm1(-k*ds) * lighting(mu,light,k);
        t *= exp(-k*ds);
    }
    out->transmittance = t;
    out->scatter = scatter*r.flux;
    aerial(out,r.length,mu,r.flux);
    return true;
}

unsigned zvolcloud_value(unsigned x)
{
    zvc_field f = {ZVC_CUMULUS,42,1,1};
    return (unsigned)(255*zvc_density(f,(zvc_vec){(x%256)/32.0,0.3,0.5}));
}
