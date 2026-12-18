/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbowldyn/zbowldyn.h"
#include <math.h>
#include <stdint.h>
#include <stddef.h>

static const double pi = 3.14159265358979323846;

static double square(double x)
{
    return x*x;
}

static double norm(zb_vec a)
{
    return hypot(hypot(a.x, a.y), a.z);
}

static bool positive(double x, double upper)
{
    return x >= 1e-8 && x <= upper;
}

/* A diagonal body plus an optional axial dyad, referred to the origin. */
static void add(zb_ball *b, double m, zb_vec c, zb_vec diag, zb_vec axis, double k)
{
    double p[] = {c.x, c.y, c.z};
    double u[] = {axis.x, axis.y, axis.z};
    double d[] = {diag.x, diag.y, diag.z};
    b->mass += m;
    b->com.x += m*c.x;
    b->com.y += m*c.y;
    b->com.z += m*c.z;
    for (int i = 0; i < 3; ++i) {
        b->inertia[i][i] += m*(d[i] + square(p[(i+1)%3]) + square(p[(i+2)%3]));
        for (int j = 0; j < 3; ++j)
            b->inertia[i][j] += m*(k*u[i]*u[j] - (i == j ? 0 : p[i]*p[j]));
    }
}

static bool drill(zb_ball *b, const zb_hole *h)
{
    double n = norm(h->axis);
    if (!positive(n, 1e6) || !positive(h->radius, b->radius) ||
        !positive(h->length, 2*b->radius) || !positive(h->density, 1e6) ||
        !(norm(h->center) <= b->radius)) return false;
    double r2 = square(h->radius);
    double t = r2/4 + square(h->length)/12;
    zb_vec u = {h->axis.x/n, h->axis.y/n, h->axis.z/n};
    add(b, -pi*r2*h->length*h->density, h->center,
        (zb_vec){t,t,t}, u, r2/2-t);
    return true;
}

static bool components(const zb_shape *s, zb_ball *b)
{
    double r = s->radius, a = s->inner;
    if (!positive(r, 1) || !(a >= 0 && a < r) ||
        !positive(s->density, 1e6) || s->count > 3) return false;
    b->radius = r;
    double sum = r*r+r*a+a*a;
    double m = (4*pi/3)*s->density*(r-a)*sum;
    double t = 0.4*(r*r + a*a*a*(r+a)/sum);
    add(b, m, (zb_vec){0}, (zb_vec){t,t,t}, (zb_vec){0}, 0);
    if (s->core_mass != 0) {
        zb_vec v = s->axes;
        if (!positive(s->core_mass, 100) || !positive(v.x,r) ||
            !positive(v.y,r) || !positive(v.z,r) || !(norm(s->center) <= r))
            return false;
        double x = square(v.x), y = square(v.y), z = square(v.z);
        add(b, s->core_mass, s->center, (zb_vec){(y+z)/5,(x+z)/5,(x+y)/5},
            (zb_vec){0}, 0);
    }
    for (unsigned i = 0; i < s->count; ++i)
        if (!drill(b, &s->holes[i])) return false;
    return true;
}

/* Symmetric Jacobi rotations accumulate principal axes in V. */
static void rotate(double a[3][3], double v[3][3], int p, int q)
{
    if (a[p][q] == 0) return;
    double theta = 0.5*atan2(2*a[p][q], a[q][q]-a[p][p]);
    double c = cos(theta), s = sin(theta);
    for (int i = 0; i < 3; ++i) {
        double x = a[i][p], y = a[i][q];
        a[i][p] = c*x-s*y;
        a[i][q] = s*x+c*y;
        x = v[i][p];
        y = v[i][q];
        v[i][p] = c*x-s*y;
        v[i][q] = s*x+c*y;
    }
    for (int i = 0; i < 3; ++i) {
        double x = a[p][i], y = a[q][i];
        a[p][i] = c*x-s*y;
        a[q][i] = s*x+c*y;
    }
    a[p][q] = a[q][p] = 0;
}

static bool principal(zb_ball *b)
{
    double a[3][3], v[3][3] = {{1,0,0},{0,1,0},{0,0,1}};
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j) a[i][j] = b->inertia[i][j];
    for (int n = 0; n < 10; ++n) {
        rotate(a,v,0,1);
        rotate(a,v,0,2);
        rotate(a,v,1,2);
    }
    for (int k = 0; k < 3; ++k) {
        if (!(a[k][k] > 1e-12)) return false;
        for (int i = 0; i < 3; ++i)
            for (int j = 0; j < 3; ++j)
                b->inverse[i][j] += v[i][k]*v[j][k]/a[k][k];
        double rg = sqrt(a[k][k]/b->mass);
        int pos = k;
        while (pos && b->rg[pos-1] > rg) {
            b->rg[pos] = b->rg[pos-1];
            --pos;
        }
        b->rg[pos] = rg;
    }
    b->differential = b->rg[2]-b->rg[0];
    b->intermediate = b->rg[2]-b->rg[1];
    return true;
}

bool zb_build(const zb_shape *s, zb_ball *out)
{
    if (!s || !out) return false;
    uintptr_t x = (uintptr_t)s, y = (uintptr_t)out;
    if (x <= y ? y-x < sizeof *s : x-y < sizeof *out) return false;
    zb_ball b = {0};
    if (!components(s,&b) || !positive(b.mass,100)) return false;
    double m = b.mass;
    zb_vec c = {b.com.x/m,b.com.y/m,b.com.z/m};
    if (norm(c) >= b.radius) return false;
    add(&b,-m,c,(zb_vec){0},(zb_vec){0},0);
    b.mass = m;
    b.com = c;
    if (!principal(&b)) return false;
    *out = b;
    return true;
}
