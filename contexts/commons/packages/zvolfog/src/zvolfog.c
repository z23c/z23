/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvolfog/zvolfog.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

static bool positive(double x) { return isfinite(x) && x > 0; }
static bool valid(double x) { return isfinite(x) && x >= 0; }
static bool unit(double x) { return valid(x) && x <= 1; }
static bool finite_vec(zv_vec p) { return isfinite(p.x) && isfinite(p.y) && isfinite(p.z); }
static bool result_ok(zv_result r) { return valid(r.radiance) && unit(r.transmission); }

static bool medium_ok(zv_medium m)
{
    return valid(m.scattering) && valid(m.absorption) &&
           valid(m.scattering + m.absorption) && valid(m.source);
}

static bool span(const void *p, size_t n, size_t size)
{
    return p && n <= (UINTPTR_MAX - (uintptr_t)p) / size;
}

static bool separate(const void *p, size_t a, const void *q, size_t b)
{
    return !a || !b || (uintptr_t)p + a <= (uintptr_t)q || (uintptr_t)q + b <= (uintptr_t)p;
}

static size_t total(zv_grid f)
{
    if (!f.nx || !f.ny || !f.nz || f.nx > SIZE_MAX / f.ny ||
        f.nx * f.ny > (SIZE_MAX / sizeof(zv_medium)) / f.nz) return 0;
    if (!positive(f.near_z) || !positive(f.far_z) || f.near_z >= f.far_z ||
        !positive(f.tan_x) || !positive(f.tan_y) || !isfinite(f.far_z / f.near_z)) return 0;
    return f.nx * f.ny * f.nz;
}

double zv_depth(zv_grid f, double k)
{
    if (!total(f) || !valid(k) || k > f.nz) return NAN;
    if (k == f.nz) return f.far_z;
    return f.near_z * pow(f.far_z / f.near_z, k / f.nz);
}

double zv_slice(zv_grid f, double z)
{
    if (!total(f) || !isfinite(z) || z < f.near_z || z > f.far_z) return NAN;
    if (z == f.far_z) return f.nz;
    return f.nz * (log(z / f.near_z) / log(f.far_z / f.near_z));
}

double zv_phase(double cosine, double g)
{
    if (!unit(fabs(cosine)) || !(fabs(g) < 1)) return NAN;
    double a = 1 - fabs(g);
    double d = a*a + 2 * (fabs(g) - g*cosine);
    return a * (1 + fabs(g)) / (12.566370614359172954 * d * sqrt(d));
}

static zv_vec difference(zv_vec a, zv_vec b)
{
    return (zv_vec){a.x-b.x, a.y-b.y, a.z-b.z};
}

static double length(zv_vec v) { return hypot(hypot(v.x, v.y), v.z); }

static zv_vec normalized(zv_vec v, double d)
{
    return (zv_vec){v.x/d, v.y/d, v.z/d};
}

static double dot(zv_vec a, zv_vec b)
{
    return fmin(1, fmax(-1, a.x*b.x + a.y*b.y + a.z*b.z));
}

static bool add_volume(zv_medium *m, zv_vec p, zv_volume v)
{
    zv_vec r = difference(p, v.center), e = v.extent;
    if (!finite_vec(r) || !positive(e.x) || !medium_ok(v.medium)) return false;
    if (v.shape == ZV_BOX) {
        if (!positive(e.y) || !positive(e.z)) return false;
        if (fabs(r.x)>e.x || fabs(r.y)>e.y || fabs(r.z)>e.z) return true;
    } else if (v.shape == ZV_SPHERE) {
        if (length(r) > e.x) return true;
    } else return false;
    m->scattering += v.medium.scattering;
    m->absorption += v.medium.absorption;
    m->source += v.medium.source;
    return medium_ok(*m);
}

static double illuminate(zv_light l, zv_vec p, zv_vec eye, double g)
{
    if (!valid(l.intensity)) return NAN;
    zv_vec dir = l.direction;
    if (l.kind != ZV_POINT) {
        double d = length(dir);
        if (!positive(d)) return NAN;
        dir = normalized(dir, d);
    }
    if (l.kind == ZV_DIRECTIONAL) return l.intensity * zv_phase(dot(dir, eye), g);
    if (l.kind != ZV_POINT && l.kind != ZV_SPOT) return NAN;
    zv_vec ray = difference(p, l.position);
    double d = length(ray);
    if (!positive(d)) return NAN;
    ray = normalized(ray, d);
    if (l.kind == ZV_SPOT) {
        if (!unit(fabs(l.cutoff))) return NAN;
        if (dot(ray, dir) < l.cutoff) return 0;
    }
    return l.intensity / d / d * zv_phase(dot(ray, eye), g);
}

static bool inject_at(zv_scene s, zv_vec p, zv_medium *out)
{
    double d = length(p);
    if (!positive(d)) return false;
    zv_vec eye = normalized(p, -d);
    double density = exp(-s.falloff * p.y);
    zv_medium m = {s.base.scattering*density, s.base.absorption*density,
                   s.base.source*density};
    for (size_t i=0; i<s.volume_count; ++i)
        if (!add_volume(&m, p, s.volumes[i])) return false;
    for (size_t i=0; i<s.light_count; ++i)
        m.source += m.scattering * illuminate(s.lights[i], p, eye, s.g);
    if (!medium_ok(m)) return false;
    *out = m;
    return true;
}

static bool scene_ok(zv_scene s, zv_medium *cells, size_t bytes)
{
    if (!medium_ok(s.base) || !valid(s.falloff) || !(fabs(s.g)<1)) return false;
    if (s.volume_count && (!span(s.volumes, s.volume_count, sizeof(zv_volume)) ||
        !separate(cells, bytes, s.volumes, s.volume_count*sizeof(zv_volume)))) return false;
    return !s.light_count || (span(s.lights, s.light_count, sizeof(zv_light)) &&
        separate(cells, bytes, s.lights, s.light_count*sizeof(zv_light)));
}

bool zv_inject(zv_grid f, zv_scene s, zv_medium *cells, size_t capacity)
{
    size_t n = total(f);
    if (!n || capacity<n || !span(cells,n,sizeof *cells) ||
        !scene_ok(s,cells,n*sizeof *cells)) return false;
    size_t i = 0;
    double start = f.near_z;
    for (size_t k=0; k<f.nz; ++k) {
        double end = zv_depth(f,k+1), z = start + (end-start)*0.5;
        if (!(end>start)) return false;
        for (size_t y=0; y<f.ny; ++y)
            for (size_t x=0; x<f.nx; ++x) {
                zv_vec p = {((2.0*x+1)/f.nx-1)*f.tan_x*z,
                            ((2.0*y+1)/f.ny-1)*f.tan_y*z, z};
                if (!inject_at(s,p,&cells[i++])) return false;
            }
        start = end;
    }
    return true;
}

bool zv_step(zv_medium m, double dz, zv_result *out)
{
    if (!out || !medium_ok(m) || !valid(dz)) return false;
    double sigma = m.scattering + m.absorption, tau = sigma*dz;
    double scale = tau <= DBL_MIN ? dz : -expm1(-tau)/sigma;
    zv_result r = {m.source*scale, exp(-tau)};
    if (!result_ok(r)) return false;
    *out = r;
    return true;
}

bool zv_integrate(zv_grid f, const zv_medium *cells, size_t count,
                  zv_result *out, size_t capacity)
{
    size_t n = total(f), plane = f.nx*f.ny;
    if (!n || count<n || capacity<n || !span(cells,n,sizeof *cells) ||
        !span(out,n,sizeof *out) || !separate(cells,n*sizeof *cells,out,n*sizeof *out)) return false;
    double start = f.near_z;
    for (size_t k=0; k<f.nz; ++k) {
        double end = zv_depth(f,k+1);
        if (!(end>start)) return false;
        for (size_t i=k*plane; i<(k+1)*plane; ++i) {
            zv_result r = k ? out[i-plane] : (zv_result){0,1}, step;
            if (!zv_step(cells[i],end-start,&step)) return false;
            r.radiance += r.transmission*step.radiance;
            r.transmission *= step.transmission;
            if (!result_ok(r)) return false;
            out[i] = r;
        }
        start = end;
    }
    return true;
}

static double mix(double a, double b, double t)
{
    return t <= 0.5 ? a + t*(b-a) : b + (1-t)*(a-b);
}

static zv_result blend(zv_result a, zv_result b, double t)
{
    return (zv_result){mix(a.radiance,b.radiance,t), mix(a.transmission,b.transmission,t)};
}

static bool bilinear(zv_grid f, const zv_result *field, size_t k, zv_vec p, zv_result *out)
{
    if (!k) {
        *out = (zv_result){0,1};
        return true;
    }
    size_t x = (size_t)p.x, y = (size_t)p.y;
    if (x>=f.nx || y>=f.ny) return false;
    size_t a = ((k-1)*f.ny+y)*f.nx+x;
    size_t b = a + (y+1<f.ny ? f.nx : 0), dx = x+1<f.nx;
    if (!result_ok(field[a]) || !result_ok(field[a+dx]) ||
        !result_ok(field[b]) || !result_ok(field[b+dx])) return false;
    *out = blend(blend(field[a],field[a+dx],p.x-x),
                 blend(field[b],field[b+dx],p.x-x),p.y-y);
    return true;
}

bool zv_sample(zv_grid f, const zv_result *field, size_t count, zv_vec p, zv_result *out)
{
    size_t n = total(f);
    if (!n || count<n || !span(field,n,sizeof *field) || !span(out,1,sizeof *out) ||
        !separate(field,n*sizeof *field,out,sizeof *out)) return false;
    double slice = zv_slice(f,p.z);
    if (!valid(slice) || !valid(p.x) || !valid(p.y) || p.x>f.nx-1 || p.y>f.ny-1) return false;
    size_t k = (size_t)slice;
    if (k>=f.nz) k = f.nz-1;
    double start = zv_depth(f,k), end = zv_depth(f,k+1);
    zv_result a, b;
    if (!(end>start) || !bilinear(f,field,k,p,&a) || !bilinear(f,field,k+1,p,&b)) return false;
    *out = blend(a,b,fmin(1,fmax(0,(p.z-start)/(end-start))));
    return true;
}

bool zv_reproject(zv_grid f, const zv_result *history, size_t count,
                  zv_vec previous, zv_result current, zv_result low,
                  zv_result high, double weight, zv_result *out)
{
    if (!result_ok(current) || !result_ok(low) || !result_ok(high) ||
        low.radiance>high.radiance || low.transmission>high.transmission ||
        !unit(weight) || !span(out,1,sizeof *out) ||
        !separate(history,total(f)*sizeof *history,out,sizeof *out)) return false;
    zv_result h;
    if (!zv_sample(f,history,count,previous,&h)) return false;
    h.radiance = fmin(high.radiance,fmax(low.radiance,h.radiance));
    h.transmission = fmin(high.transmission,fmax(low.transmission,h.transmission));
    *out = blend(current,h,weight);
    return true;
}
