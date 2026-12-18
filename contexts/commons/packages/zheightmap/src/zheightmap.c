/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zh_overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (n > UINTPTR_MAX - x || m > UINTPTR_MAX - y) return true;
    return x <= y ? y - x < n : x - y < m;
}

size_t zh_capacity(size_t w, size_t d)
{
    size_t limit = PTRDIFF_MAX / sizeof(double), total = 0;
    if (w < 2 || d < 2 || w > UINT32_MAX || d > UINT32_MAX || w > limit / d)
        return 0;
    --w;
    --d;
    for (;;) {
        if (w*d > limit - total) return 0;
        total += w*d;
        if (w == 1 && d == 1) return total;
        w = (w+1)/2;
        d = (d+1)/2;
    }
}

bool zh_output(const zh_grid *g, const void *p, size_t bytes)
{
    if (!g || !p || !g->samples || !g->maxima) return false;
    size_t n = zh_capacity(g->width, g->depth);
    return n && !zh_overlap(g, sizeof *g, p, bytes) &&
        !zh_overlap(g->samples, g->width*g->depth*sizeof(double), p, bytes) &&
        !zh_overlap(g->maxima, n*sizeof(double), p, bytes);
}

static double tangent(const double *v, size_t i, size_t n, size_t s, zh_mode mode)
{
    if (n == 2) return v[s] - v[0];
    if (mode == ZH_CUBIC && n >= 4) {
        size_t a = i == 0 ? 0 : (i+2 < n ? i-1 : n-4);
        const double *p = v + a*s;
        double b = p[s]-p[0], c = p[2*s]-p[s]-b;
        double d = p[3*s]-p[2*s]-b-c-c, t = i-a;
        return b + (t-0.5)*c + (3*t*t-6*t+2)*d/6;
    }
    if (!i) return (4*v[s]-3*v[0]-v[2*s])/2;
    if (i == n-1) return (3*v[i*s]-4*v[(i-1)*s]+v[(i-2)*s])/2;
    return (v[(i+1)*s]-v[(i-1)*s])/2;
}

static void curve(const double *v, size_t i, size_t n, size_t s, zh_mode mode,
                  double a[4])
{
    double b = tangent(v,i,n,s,mode), c = tangent(v,i+1,n,s,mode);
    double delta = v[(i+1)*s]-v[i*s];
    a[0] = v[i*s];
    a[1] = b;
    a[2] = 3*delta-2*b-c;
    a[3] = b+c-2*delta;
}

zh_patch zh_cell(const zh_grid *g, size_t x, size_t z)
{
    size_t n = g->depth < 5 ? g->depth : 5;
    size_t start = z ? z-1 : 0;
    if (start > g->depth-n) start = g->depth-n;
    double rows[20];
    for (size_t j = 0; j < n; ++j)
        curve(g->samples+(start+j)*g->width,x,g->width,1,g->mode,rows+4*j);
    zh_patch p;
    for (size_t i = 0; i < 4; ++i)
        curve(rows+i,z-start,n,4,g->mode,p.a[i]);
    return p;
}

/* Every nonconstant monomial on the unit square lies in [0,1]. */
static double upper(zh_patch p)
{
    double bound = p.a[0][0];
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j)
            if ((i || j) && p.a[i][j] > 0)
                bound = nextafter(bound + p.a[i][j], INFINITY);
    return bound;
}

static void reduce(double *level, size_t w, size_t d)
{
    while (w > 1 || d > 1) {
        double *next = level + w*d;
        size_t stride = (w+1)/2;
        for (size_t z = 0; z < d; ++z) {
            for (size_t x = 0; x < w; ++x) {
                size_t k = (z/2)*stride+x/2;
                double h = level[z*w+x];
                next[k] = ((x|z)&1) ? fmax(next[k],h) : h;
            }
        }
        level = next;
        w = stride;
        d = (d+1)/2;
    }
}

static bool valid_samples(const double *v, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (!(fabs(v[i]) <= 1e60)) return false;
    return true;
}

bool zh_build(zh_grid *g, size_t w, size_t d, zh_mode mode,
              const double *v, size_t count, double *m, size_t capacity)
{
    size_t n = zh_capacity(w,d);
    if (!n || !g || !v || !m || count < w*d || capacity < n) return false;
    if (mode != ZH_CATMULL && mode != ZH_CUBIC) return false;
    zh_grid tmp = {w,d,v,m,mode};
    if (!zh_output(&tmp,g,sizeof *g) || zh_overlap(v,w*d*sizeof *v,m,n*sizeof *m))
        return false;
    if (!valid_samples(v,w*d)) return false;
    for (size_t z = 0; z < d-1; ++z)
        for (size_t x = 0; x < w-1; ++x)
            m[z*(w-1)+x] = upper(zh_cell(&tmp,x,z));
    reduce(m,w-1,d-1);
    *g = tmp;
    return true;
}

static void geometry(zh_surface *r)
{
    double a = r->dx, b = r->dz, u = r->xx, v = r->xz, w = r->zz;
    double s = hypot(a,b), l = hypot(1,s);
    r->nx = -a/l;
    r->ny = 1/l;
    r->nz = -b/l;
    r->slope = atan(s);
    r->gaussian = (u*w-v*v)/(l*l*l*l);
    r->mean = ((1+b*b)*u-2*a*b*v+(1+a*a)*w)/(2*l*l*l);
    if (s > 0) {
        a /= s;
        b /= s;
        r->profile = -(a*a*u+2*a*b*v+b*b*w)/(l*l*l);
        r->planform = -(b*b*u-2*a*b*v+a*a*w)/s;
    }
}

static double clamp(double x, size_t n)
{
    return fmax(0,fmin(x,n-1));
}

bool zh_eval(const zh_grid *g, double x, double z, zh_surface *out)
{
    if (!zh_output(g,out,sizeof *out) || !isfinite(x) || !isfinite(z)) return false;
    x = clamp(x,g->width);
    z = clamp(z,g->depth);
    size_t ix = fmin(x,g->width-2), iz = fmin(z,g->depth-2);
    zh_patch p = zh_cell(g,ix,iz);
    x -= ix;
    z -= iz;
    zh_surface r = {0};
    for (int i = 3; i >= 0; --i) {
        double a = 0, b = 0, c = 0;
        for (int j = 3; j >= 0; --j) {
            c = c*z+2*b;
            b = b*z+a;
            a = a*z+p.a[i][j];
        }
        r.xx = r.xx*x+2*r.dx;
        r.dx = r.dx*x+r.height;
        r.height = r.height*x+a;
        r.xz = r.xz*x+r.dz;
        r.dz = r.dz*x+b;
        r.zz = r.zz*x+c;
    }
    geometry(&r);
    if (!isfinite(r.planform)) return false;
    *out = r;
    return true;
}

bool zh_ground(const zh_grid *g, zh_point *p, double limit, bool *walk)
{
    if (!zh_output(g,p,sizeof *p) || !zh_output(g,walk,sizeof *walk) ||
        zh_overlap(p,sizeof *p,walk,sizeof *walk)) return false;
    zh_surface r;
    if (!isfinite(limit) || limit < 0 || limit > acos(0) ||
        !isfinite(p->y) || !zh_eval(g,p->x,p->z,&r)) return false;
    *p = (zh_point){clamp(p->x,g->width),r.height,clamp(p->z,g->depth)};
    *walk = r.slope <= limit;
    return true;
}
