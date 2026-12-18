/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zhelmholtz/zhelmholtz.h"
#include <math.h>
#include <string.h>

static bool separate(const void *a, size_t m, const void *b, size_t n)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return a && b && x <= UINTPTR_MAX - m && y <= UINTPTR_MAX - n &&
           (x < y ? y - x >= m : x - y >= n);
}

static bool finite_vec(zh_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static zh_vec scale(zh_vec v, double a)
{
    return (zh_vec){v.x*a, v.y*a, v.z*a};
}

static zh_vec add(zh_vec a, zh_vec b)
{
    return (zh_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static double dot(zh_vec a, zh_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zh_vec cross(zh_vec a, zh_vec b)
{
    return (zh_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static double fade(double x)
{
    return x*x*x*(10 + x*(6*x-15));
}

static double slope(double x)
{
    return 30*x*x*(1-x)*(1-x);
}

static uint64_t mix(uint64_t x)
{
    x = (x ^ (x >> 30))*UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27))*UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static zh_vec direction(uint64_t h)
{
    return (zh_vec){h & 1 ? 1 : -1, h & 2 ? 1 : -1, h & 4 ? 1 : -1};
}

/* Each corner contributes a scalar gradient dot product times a vector.
   curl(f a) = grad(f) cross a for constant a. */
static void corner(zh_sample *s, zh_vec r, uint64_t h, unsigned bits)
{
    zh_vec sign = direction(bits);
    double x = 1 + sign.x*r.x, y = 1 + sign.y*r.y, z = 1 + sign.z*r.z;
    double a = fade(x), b = fade(y), c = fade(z);
    zh_vec dw = {sign.x*slope(x)*b*c, sign.y*slope(y)*a*c, sign.z*slope(z)*a*b};
    zh_vec g = direction(h), axis = direction(h >> 3);
    double f = dot(g, r);
    zh_vec df = add(scale(g, a*b*c), scale(dw, f));
    s->potential = add(s->potential, scale(axis, f*a*b*c));
    s->velocity = add(s->velocity, cross(df, axis));
}

static zh_sample lattice(zh_vec p, uint64_t seed)
{
    int64_t x = (int64_t)floor(p.x), y = (int64_t)floor(p.y), z = (int64_t)floor(p.z);
    zh_sample s = {0};
    for (unsigned i = 0; i < 8; ++i) {
        int64_t a = x + (i & 1), b = y + ((i >> 1) & 1), c = z + (i >> 2);
        uint64_t h = mix(mix(mix(seed ^ (uint64_t)a) ^ (uint64_t)b) ^ (uint64_t)c);
        corner(&s, (zh_vec){p.x-a, p.y-b, p.z-c}, h, i);
    }
    return s;
}

static double excess(double x, double extent)
{
    return fabs(x) > extent ? copysign(fabs(x)-extent, x) : 0;
}

static bool distance_normal(const zh_wall *w, zh_vec p, double *d, zh_vec *n)
{
    zh_vec r = add(p, scale(w->center, -1)), q = w->normal_or_halfsize;
    if (!finite_vec(r) || !finite_vec(q) || !isfinite(w->radius))
        return false;
    if (w->shape == ZH_PLANE) {
        double len = hypot(hypot(q.x, q.y), q.z);
        if (!(len > 0) || !isfinite(len)) return false;
        *n = (zh_vec){q.x/len, q.y/len, q.z/len};
        *d = dot(*n, r);
        return isfinite(*d);
    }
    if (w->shape == ZH_BOX) {
        if (q.x <= 0 || q.y <= 0 || q.z <= 0) return false;
        r = (zh_vec){excess(r.x,q.x), excess(r.y,q.y), excess(r.z,q.z)};
    } else if (w->shape != ZH_SPHERE || w->radius < w->width) {
        return false;
    }
    double len = hypot(hypot(r.x, r.y), r.z);
    *n = len > 0 ? (zh_vec){r.x/len, r.y/len, r.z/len} : (zh_vec){0};
    *d = w->shape == ZH_BOX ? len : len-w->radius;
    return isfinite(*d);
}

static bool modulate(zh_sample *s, const zh_wall *w, zh_vec p)
{
    double d;
    zh_vec n;
    if (!isfinite(w->width) || w->width <= 0 || !distance_normal(w,p,&d,&n))
        return false;
    if (d >= w->width) return true;
    double t = d <= -w->width ? -1 : d/w->width;
    double a, b;
    if (w->shape == ZH_BOX) {
        a = fade(t);
        b = slope(t);
    } else {
        /* Odd extension gives a nonzero derivative at the slip surface. */
        a = t*(15 + t*t*(3*t*t - 10))/8;
        b = 15*(1-t*t)*(1-t*t)/8;
    }
    s->velocity = add(scale(s->velocity,a), scale(cross(n,s->potential),b/w->width));
    s->potential = scale(s->potential,a);
    return true;
}

bool zh_noise(zh_vec p, double wavelength, uint64_t seed,
              const zh_wall *wall, zh_sample *out)
{
    if (!out || !isfinite(wavelength) || wavelength <= 0) return false;
    if (wall && !separate(wall,sizeof *wall,out,sizeof *out)) return false;
    zh_vec q = {p.x/wavelength, p.y/wavelength, p.z/wavelength};
    if (!finite_vec(q) || fabs(q.x) >= 0x1p52 || fabs(q.y) >= 0x1p52 ||
        fabs(q.z) >= 0x1p52) return false;
    zh_sample s = lattice(q,seed);
    s.velocity = scale(s.velocity,1/wavelength);
    if (wall && !modulate(&s,wall,p)) return false;
    if (!finite_vec(s.velocity) || !finite_vec(s.potential)) return false;
    *out = s;
    return true;
}

static size_t count(zh_grid g)
{
    size_t max = SIZE_MAX / sizeof(zh_vec);
    if (!g.nx || !g.ny || !g.nz || g.nx > max/g.ny || g.nx*g.ny > max/g.nz)
        return 0;
    return g.nx*g.ny*g.nz;
}

typedef struct { size_t x, y, z; } indices;

static size_t shift(size_t i, size_t step, size_t size, bool forward)
{
    size_t k = i/step % size, span = step*(size-1);
    if (forward) return k+1 == size ? i-span : i+step;
    return k == 0 ? i+span : i-step;
}

static indices neighbors(zh_grid g, size_t i, bool forward)
{
    return (indices){shift(i,1,g.nx,forward), shift(i,g.nx,g.ny,forward),
                     shift(i,g.nx*g.ny,g.nz,forward)};
}

static double divergence(const zh_vec *v, size_t i, indices m)
{
    return (v[i].x-v[m.x].x) + (v[i].y-v[m.y].y) + (v[i].z-v[m.z].z);
}

static uint64_t fold(uint64_t h, double value)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    uint64_t bits;
    memcpy(&bits,&value,sizeof bits);
    return mix(h ^ bits);
}

bool zh_measure(zh_grid g, const zh_vec *v, zh_stats *out)
{
    size_t n = count(g);
    if (!n || !separate(v,n*sizeof *v,out,sizeof *out)) return false;
    zh_stats s = {.digest = mix(mix(mix(g.nx)^g.ny)^g.nz)};
    for (size_t i = 0; i < n; ++i) {
        double d = fabs(divergence(v,i,neighbors(g,i,false)));
        s.energy += 0.5*dot(v[i],v[i]);
        if (!isfinite(d) || !isfinite(s.energy)) return false;
        if (d > s.max_divergence) s.max_divergence = d;
        s.digest = fold(fold(fold(s.digest,v[i].x),v[i].y),v[i].z);
    }
    *out = s;
    return true;
}

static bool distinct(size_t n, const zh_vec *v, zh_vec *u, zh_vec *a, double *phi)
{
    size_t m = n*sizeof *v, k = n*sizeof *phi;
    return separate(v,m,u,m) && separate(v,m,a,m) && separate(v,m,phi,k) &&
           separate(u,m,a,m) && separate(u,m,phi,k) && separate(a,m,phi,k);
}

static void sweep(zh_grid g, size_t n, const zh_vec *v, double *p)
{
    for (size_t i = 0; i < n; ++i) {
        indices m = neighbors(g,i,false), f = neighbors(g,i,true);
        double sum = p[m.x]+p[m.y]+p[m.z]+p[f.x]+p[f.y]+p[f.z];
        p[i] = (sum-divergence(v,i,m))/6;
    }
}

bool zh_project(zh_grid g, const zh_vec *v, zh_vec *u, zh_vec *a,
                double *phi, size_t sweeps, double tolerance)
{
    size_t n = count(g);
    if (!n || !sweeps || !isfinite(tolerance) || tolerance <= 0 ||
        !distinct(n,v,u,a,phi)) return false;
    for (size_t i = 0; i < n; ++i)
        if (!finite_vec(v[i])) return false;
    for (size_t i = 0; i < n; ++i) phi[i] = 0;
    for (size_t k = 0; k < sweeps; ++k) {
        sweep(g,n,v,phi);
        for (size_t i = 0; i < n; ++i) {
            indices f = neighbors(g,i,true);
            a[i] = (zh_vec){phi[f.x]-phi[i],phi[f.y]-phi[i],phi[f.z]-phi[i]};
            u[i] = add(v[i],scale(a[i],-1));
        }
        double worst = 0;
        for (size_t i = 0; i < n; ++i) {
            double d = fabs(divergence(u,i,neighbors(g,i,false)));
            if (!isfinite(d)) return false;
            if (d > worst) worst = d;
        }
        if (worst <= tolerance) return true;
    }
    return false;
}
