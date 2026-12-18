/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <limits.h>

static bool radius(double h)
{
    return h >= 1e-8 && h <= 1e8;
}

static double norm3(double h)
{
    return 21.0 / (2.0 * 3.14159265358979323846 * h*h*h);
}

double zs_kernel(double r, double h)
{
    if (!radius(h) || !(r >= 0 && r < h)) return 0;
    double q = r/h, t = 1-q;
    return norm3(h)*t*t*t*t*(1+4*q);
}

zs_vec zs_gradient(zs_vec d, double h)
{
    if (!radius(h) || !zs_bounded(d)) return (zs_vec){0};
    double r = sqrt(dot(d,d));
    if (r >= h) return (zs_vec){0};
    double t = 1-r/h;
    return scale(d, -20*norm3(h)*t*t*t/(h*h));
}

bool zs_bounded(zs_vec a)
{
    return fabs(a.x) <= 1e12 && fabs(a.y) <= 1e12 && fabs(a.z) <= 1e12;
}

static bool separate(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (na > UINTPTR_MAX-x || nb > UINTPTR_MAX-y) return false;
    return x+na <= y || y+nb <= x;
}

static bool storage(zs_fluid f)
{
    if (!f.p || !f.w || !f.n || f.n > SIZE_MAX/sizeof *f.w ||
        f.n > SIZE_MAX/sizeof *f.p) return false;
    if ((uintptr_t)f.p % _Alignof(zs_particle) ||
        (uintptr_t)f.w % _Alignof(zs_work)) return false;
    return separate(f.p, f.n*sizeof *f.p, f.w, f.n*sizeof *f.w);
}

static bool inside(zs_vec a, zs_vec box)
{
    return a.x >= 0 && a.x <= box.x && a.y >= 0 && a.y <= box.y &&
           a.z >= 0 && a.z <= box.z;
}

static bool valid(zs_fluid f)
{
    if (!storage(f) || !radius(f.h) || !zs_bounded(f.gravity)) return false;
    if (!(f.mass >= 1e-16 && f.mass <= 1e16 &&
          f.rho0 >= 1e-16 && f.rho0 <= 1e16)) return false;
    double limit = (INT_MAX/2)*f.h;
    return zs_bounded(f.box) && inside(f.box, (zs_vec){limit,limit,limit}) &&
           f.box.x > 0 && f.box.y > 0 && f.box.z > 0;
}

static size_t bucket(zs_fluid f, const int *cell, int slot)
{
    uint64_t x = (uint64_t)(cell[0]+slot%3-1);
    uint64_t y = (uint64_t)(cell[1]+slot/3%3-1);
    uint64_t z = (uint64_t)(cell[2]+slot/9-1);
    return ((x*73856093u) ^ (y*19349663u) ^ (z*83492791u)) % f.n;
}

static bool same_cell(const int *a, const int *b, int slot)
{
    return b[0]-a[0] == slot%3-1 && b[1]-a[1] == slot/3%3-1 &&
           b[2]-a[2] == slot/9-1;
}

bool zs_next(zs_fluid f, size_t i, cursor *c, size_t *j)
{
    const int *cell = f.w[i].cell;
    for (;;) {
        if (c->link == SIZE_MAX) {
            if (c->slot == 27) return false;
            c->link = f.w[bucket(f, cell, c->slot++)].head;
            continue;
        }
        size_t k = c->link;
        c->link = f.w[k].next;
        if (k == i || !same_cell(cell, f.w[k].cell, c->slot-1)) continue;
        zs_vec d = sub(f.p[i].x, f.p[k].x);
        if (dot(d,d) >= f.h*f.h) continue;
        *j = k;
        return true;
    }
}

size_t zs_neighbors(zs_fluid f, size_t i, size_t *out, size_t capacity)
{
    if (!storage(f) || i >= f.n || !out || capacity < f.n-1 ||
        (uintptr_t)out % _Alignof(size_t)) return SIZE_MAX;
    size_t bytes = (f.n-1)*sizeof *out;
    if (!separate(out,bytes,f.p,f.n*sizeof *f.p) ||
        !separate(out,bytes,f.w,f.n*sizeof *f.w)) return SIZE_MAX;
    size_t n = 0, j;
    EACH_NEIGHBOR(f,i,j) out[n++] = j;
    return n;
}

static void measure(zs_fluid f, size_t i)
{
    zs_vec sum = {0};
    double squares = 0, density = f.mass*zs_kernel(0,f.h);
    size_t j;
    EACH_NEIGHBOR(f,i,j) {
        zs_vec d = sub(f.p[i].x, f.p[j].x);
        zs_vec g = scale(zs_gradient(d,f.h), f.mass/f.rho0);
        density += f.mass*zs_kernel(sqrt(dot(d,d)),f.h);
        sum = add(sum,g);
        squares += dot(g,g);
    }
    double diagonal = dot(sum,sum)+squares;
    f.w[i].sum = sum;
    f.w[i].alpha = diagonal > 1e-100 ? 1/diagonal : 0;
    f.w[i].density = density;
}

bool zs_build(zs_fluid f)
{
    if (!valid(f)) return false;
    for (size_t i = 0; i < f.n; ++i)
        if (!inside(f.p[i].x,f.box) || !zs_bounded(f.p[i].v)) return false;
    for (size_t i = 0; i < f.n; ++i) f.w[i].head = SIZE_MAX;
    for (size_t i = 0; i < f.n; ++i) {
        zs_vec x = f.p[i].x;
        int *cell = f.w[i].cell;
        cell[0] = (int)(x.x/f.h);
        cell[1] = (int)(x.y/f.h);
        cell[2] = (int)(x.z/f.h);
        size_t b = bucket(f,cell,13);
        f.w[i].next = f.w[b].head;
        f.w[b].head = i;
    }
    for (size_t i = 0; i < f.n; ++i) measure(f,i);
    return true;
}
