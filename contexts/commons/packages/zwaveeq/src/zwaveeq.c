/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwaveeq/zwaveeq.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

static bool overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return n > UINTPTR_MAX - x || m > UINTPTR_MAX - y ||
           (x <= y ? y - x < n : x - y < m);
}

static bool shape(zwaveeq_config g, size_t *n)
{
    if (g.nx < 3 || g.ny < 3 || g.nz < 3) return false;
    if (g.sponge > (g.nx-1)/2 || g.sponge > (g.ny-1)/2 ||
        g.sponge > (g.nz-1)/2) return false;
    if (g.nx > SIZE_MAX/g.ny || g.nx*g.ny > SIZE_MAX/g.nz) return false;
    *n = g.nx*g.ny*g.nz;
    return *n <= PTRDIFF_MAX/(3*sizeof(double));
}

static bool positive(double v)
{
    return isfinite(v) && v > 0;
}

static double courant(zwaveeq_config g)
{
    if (!positive(g.c) || !positive(g.dt) || !positive(g.h)) return 0;
    int ec, et, eh;
    long double c = frexp(g.c, &ec), dt = frexp(g.dt, &et), h = frexp(g.h, &eh);
    int exponent = ec + et - eh;
    if (exponent > 1) return 0;
    long double ratio = scalbnl(c*dt/h, exponent);
    if (!(ratio > 0 && ratio <= 0.577350269189625764509L)) return 0;
    return (double)ratio;
}

bool zwaveeq_init(zwaveeq *s, zwaveeq_config g, double *p, size_t capacity)
{
    size_t n;
    if (!s || !p || !shape(g, &n) || capacity < 3*n) return false;
    size_t bytes = 3*n*sizeof(double);
    if (overlap(s, sizeof *s, p, bytes)) return false;
    if (g.solid && (g.solid_count < n || overlap(s, sizeof *s, g.solid, n) ||
                    overlap(p, bytes, g.solid, n))) return false;
    double l = courant(g);
    if (l*l == 0) return false;
    for (size_t i = 0; i < 3*n; ++i) p[i] = 0;
    *s = (zwaveeq){g, p, p+n, p+2*n, l, n};
    return true;
}

static bool solid(const zwaveeq *s, size_t i)
{
    return s->grid.solid && s->grid.solid[i];
}

static size_t depth(size_t x, size_t n)
{
    return x < n-1-x ? x : n-1-x;
}

static size_t distance_to_wall(zwaveeq_config g, size_t x, size_t y, size_t z)
{
    size_t a = depth(x,g.nx), b = depth(y,g.ny), c = depth(z,g.nz);
    size_t d = a < b ? a : b;
    return d < c ? d : c;
}

static double difference(const zwaveeq *s, size_t i, size_t j)
{
    return solid(s,j) ? 0 : s->pressure[j] - s->pressure[i];
}

static double axis(const zwaveeq *s, size_t i, size_t x, size_t n, size_t stride)
{
    double a = x ? difference(s,i,i-stride) : 0;
    return a + (x+1 < n ? difference(s,i,i+stride) : 0);
}

static double damping(size_t width, size_t d)
{
    if (d >= width) return 0;
    double r = (double)(width-d)/width;
    return 0.08*r*r;
}

static void advance(zwaveeq *s, size_t i, size_t x, size_t y, size_t z)
{
    zwaveeq_config g = s->grid;
    size_t d = distance_to_wall(g,x,y,z);
    if (solid(s,i) || (g.mur && !d)) {
        s->next[i] = 0;
        return;
    }
    double lap = axis(s,i,x,g.nx,1) + axis(s,i,y,g.ny,g.nx)
               + axis(s,i,z,g.nz,g.nx*g.ny);
    double a = damping(g.sponge,d);
    s->next[i] = (2*s->pressure[i] - (1-a)*s->previous[i]
                  + s->lambda*s->lambda*lap)/(1+a);
}

static size_t inward(size_t x, size_t n)
{
    if (!x) return 1;
    return x == n-1 ? x-1 : x;
}

static void absorb(zwaveeq *s, size_t i, size_t x, size_t y, size_t z)
{
    zwaveeq_config g = s->grid;
    size_t u = inward(x,g.nx), v = inward(y,g.ny), w = inward(z,g.nz);
    int faces = (u != x) + (v != y) + (w != z);
    if (!faces || solid(s,i)) return;
    size_t j = (w*g.ny+v)*g.nx+u;
    double r = sqrt((double)faces);
    double k = (s->lambda-r)/(s->lambda+r);
    s->next[i] = (s->pressure[j] + k*(s->next[j]-s->pressure[i]))
               * (1-damping(g.sponge,0));
}

static void sweep(zwaveeq *s, bool boundary)
{
    size_t i = 0;
    for (size_t z = 0; z < s->grid.nz; ++z)
        for (size_t y = 0; y < s->grid.ny; ++y)
            for (size_t x = 0; x < s->grid.nx; ++x, ++i) {
                if (boundary) absorb(s,i,x,y,z);
                else advance(s,i,x,y,z);
            }
}

static bool valid_source(const zwaveeq *s, zwaveeq_source a)
{
    zwaveeq_config g = s->grid;
    if (a.x >= g.nx || a.y >= g.ny || a.z >= g.nz || !isfinite(a.amplitude))
        return false;
    if (g.mur && !distance_to_wall(g,a.x,a.y,a.z)) return false;
    return !solid(s,(a.z*g.ny+a.y)*g.nx+a.x);
}

bool zwaveeq_step(zwaveeq *s, const zwaveeq_source *source)
{
    if (!s || !s->count || !s->pressure || !s->previous || !s->next) return false;
    zwaveeq_source a = {0};
    if (source) {
        a = *source;
        if (!valid_source(s,a)) return false;
    }
    for (size_t i = 0; i < s->count; ++i)
        if (!isfinite(s->pressure[i]) || !isfinite(s->previous[i])) return false;
    sweep(s,false);
    if (source) s->next[(a.z*s->grid.ny+a.y)*s->grid.nx+a.x] += a.amplitude;
    if (s->grid.mur) sweep(s,true);
    for (size_t i = 0; i < s->count; ++i)
        if (!isfinite(s->next[i])) return false;
    double *tmp = s->previous;
    s->previous = s->pressure;
    s->pressure = s->next;
    s->next = tmp;
    return true;
}

static bool large_gap(double t, double center)
{
    return signbit(t) != signbit(center) && fabs(t) > DBL_MAX-fabs(center);
}

double zwaveeq_gaussian(double t, double center, double sigma)
{
    if (!isfinite(t) || !isfinite(center) || !positive(sigma)) return NAN;
    double q = large_gap(t,center) ? 2*((0.5*t-0.5*center)/sigma) : (t-center)/sigma;
    return fabs(q) > 40 ? 0 : exp(-0.5*q*q);
}

double zwaveeq_ricker(double t, double center, double frequency)
{
    if (!isfinite(t) || !isfinite(center) || !positive(frequency)) return NAN;
    double cycles = large_gap(t,center) ? 2*(frequency*(0.5*t-0.5*center))
                                         : frequency*(t-center);
    double q = 3.141592653589793*cycles;
    return fabs(q) > 28 ? 0 : (1-2*q*q)*exp(-q*q);
}

static bool inside(double x, size_t n)
{
    return x >= 0 && x <= (double)(n-1) && (size_t)x < n;
}

double zwaveeq_probe(const zwaveeq *s, double x, double y, double z)
{
    if (!s || !s->pressure || !s->count) return NAN;
    zwaveeq_config g = s->grid;
    if (!inside(x,g.nx) || !inside(y,g.ny) || !inside(z,g.nz)) return NAN;
    size_t i = ((size_t)z*g.ny+(size_t)y)*g.nx+(size_t)x;
    x -= (size_t)x;
    y -= (size_t)y;
    z -= (size_t)z;
    double sum = 0;
    for (unsigned k = 0; k < 8; ++k) {
        double weight = (k&1 ? x : 1-x)*(k&2 ? y : 1-y)*(k&4 ? z : 1-z);
        size_t j = i + (k&1) + ((k>>1)&1)*g.nx + (k>>2)*g.nx*g.ny;
        if (weight) sum += weight*s->pressure[j];
    }
    return sum;
}

static double edge(const zwaveeq *s, size_t i, size_t j)
{
    return difference(s,i,j)*(s->previous[j]-s->previous[i]);
}

double zwaveeq_energy(const zwaveeq *s)
{
    if (!s || !s->count || !s->pressure || !s->previous) return NAN;
    zwaveeq_config g = s->grid;
    double energy = 0;
    for (size_t i = 0; i < s->count; ++i) {
        if (solid(s,i)) continue;
        double v = s->pressure[i]-s->previous[i], grad = 0;
        if (i%g.nx) grad += edge(s,i,i-1);
        if ((i/g.nx)%g.ny) grad += edge(s,i,i-g.nx);
        if (i >= g.nx*g.ny) grad += edge(s,i,i-g.nx*g.ny);
        energy += v*v + s->lambda*s->lambda*grad;
    }
    return 0.5*energy;
}
