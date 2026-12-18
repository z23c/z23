/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "grid.h"
#include <stdint.h>

enum { planes = 13 };

static bool parameters(zflip_config c)
{
    return (unsigned)c.mode <= 1 && (unsigned)c.kernel <= 1 && (unsigned)c.solver <= 1
        && c.alpha >= 0 && c.alpha <= 1 && c.confinement >= 0 && c.confinement <= 100;
}

size_t zflip_size(zflip_config c)
{
    if (c.nx < 2 || c.ny < 2 || !c.nz || !c.iterations) return 0;
    if (!parameters(c)) return 0;
    size_t n = planes;
    size_t dims[] = {c.nx, c.ny, c.nz};
    for (int a = 0; a < 3; ++a) {
        if (!(fabs(c.gravity[a]) <= 1e10) || dims[a] > INT32_MAX) return 0;
        if (dims[a]+1 > SIZE_MAX / sizeof(double) / n) return 0;
        n *= dims[a]+1;
    }
    return n;
}

static bool separate(void *a, size_t na, void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (na > UINTPTR_MAX-x || nb > UINTPTR_MAX-y) return false;
    return x+na <= y || y+nb <= x;
}

static bool valid(const grid *g, const zflip_particle *p)
{
    if (!(p->mass >= 1e-12 && p->mass <= 1e12)) return false;
    for (int a = 0; a < g->dim; ++a) {
        if (!(p->x[a] >= 0 && p->x[a] < g->extent[a])) return false;
        if (!(fabs(p->v[a]) <= 1e10)) return false;
        for (int b = 0; b < g->dim; ++b)
            if (!(fabs(p->C[a][b]) <= 1e10)) return false;
    }
    return true;
}

static grid layout(zflip_config c, double *s, size_t m)
{
    grid g = {.cfg=c, .extent={c.nx,c.ny,c.nz}, .dim=c.nz == 1 ? 2 : 3};
    g.out = (zflip_result){.count=m, .stride={1,c.nx+1,(c.nx+1)*(c.ny+1)},
                           .pressure=s, .fluid=s+m};
    for (int a = 0; a < 3; ++a) {
        g.out.velocity[a] = s+(2+a)*m;
        g.before[a] = s+(5+a)*m;
    }
    for (int a = 0; a < 5; ++a) g.work[a] = s+(8+a)*m;
    return g;
}

typedef struct {
    size_t index[3];
    double weight[3], offset[3], variance;
    int n;
} axis;

/* Merge outlying samples onto the nearest face. Center the local fit
   about its weighted mean so the affine term has zero net impulse. */
static axis stencil(const grid *g, double x, int a, int face)
{
    if (a == g->dim) return (axis){.n=1,.weight={1}};
    bool quad = g->cfg.kernel == ZFLIP_QUADRATIC;
    double u = x - (a == face ? 0 : .5);
    double start = u - (quad ? .5 : 0);
    int64_t base = (int64_t)start - (start < (int64_t)start);
    double t = u-base;
    axis s = {.n=quad ? 3 : 2, .weight={1-t,t}};
    if (quad) {
        s.weight[0] = .5*(1.5-t)*(1.5-t);
        s.weight[1] = .75-(t-1)*(t-1);
        s.weight[2] = .5*(t-.5)*(t-.5);
    }
    int64_t last = g->extent[a] - (a != face);
    double mean = 0;
    for (int j=0; j<s.n; ++j) {
        int64_t i = base+j;
        if (i < 0) i = 0;
        if (i > last) i = last;
        s.index[j] = i*g->out.stride[a];
        s.offset[j] = i-u;
        mean += s.weight[j]*s.offset[j];
    }
    for (int j=0; j<s.n; ++j) {
        s.offset[j] -= mean;
        s.variance += s.weight[j]*s.offset[j]*s.offset[j];
    }
    return s;
}

typedef struct { double pic, delta, moment[3]; } sample;
typedef enum { scatter, gather, trace } operation;

static void visit(grid *g, zflip_particle *p, int a, operation op,
                  size_t i, double w, const double d[3], sample *s)
{
    double *u = g->out.velocity[a];
    if (op == scatter) {
        double v = p->v[a];
        if (g->cfg.mode == ZFLIP_APIC)
            for (int b=0; b<g->dim; ++b) v += p->C[a][b]*d[b];
        u[i] += w*p->mass*v;
        g->work[a][i] += w*p->mass;
        return;
    }
    s->pic += w*u[i];
    if (op == trace) return;
    s->delta += w*(u[i]-g->before[a][i]);
    for (int b=0; b<g->dim; ++b) s->moment[b] += w*u[i]*d[b];
}

static double transfer(grid *g, zflip_particle *p, int a, operation op)
{
    axis x = stencil(g,p->x[0],0,a), y = stencil(g,p->x[1],1,a);
    axis z = stencil(g,g->dim==3 ? p->x[2] : 0,2,a);
    sample s = {0};
    for (int k=0; k<z.n; ++k)
        for (int j=0; j<y.n; ++j)
            for (int i=0; i<x.n; ++i) {
                double d[] = {x.offset[i],y.offset[j],z.offset[k]};
                visit(g,p,a,op,x.index[i]+y.index[j]+z.index[k],
                      x.weight[i]*y.weight[j]*z.weight[k],d,&s);
            }
    if (op != gather) return s.pic;
    double variance[] = {x.variance,y.variance,z.variance};
    bool affine = g->cfg.mode == ZFLIP_APIC;
    for (int b=0; b<g->dim; ++b)
        p->C[a][b] = affine && variance[b] > 1e-14 ? s.moment[b]/variance[b] : 0;
    double alpha = affine ? 0 : g->cfg.alpha;
    return (1-alpha)*s.pic + alpha*(p->v[a]+s.delta);
}

static void deposit(grid *g, zflip_particle *p)
{
    size_t cell = 0;
    for (int a=0; a<g->dim; ++a) {
        cell += (size_t)p->x[a]*g->out.stride[a];
        transfer(g,p,a,scatter);
    }
    g->out.fluid[cell] = 1;
}

static void normalize(grid *g)
{
    for (int a=0; a<g->dim; ++a)
        for (size_t i=0; i<g->out.count; ++i) {
            size_t j = i/g->out.stride[a] % (g->extent[a]+1);
            double w = g->work[a][i];
            double u = w > 0 && j && j < g->extent[a] ? g->out.velocity[a][i]/w : 0;
            g->before[a][i] = g->out.velocity[a][i] = u;
        }
}

static double bound(double x, size_t n)
{
    if (x < 0) return 0;
    return x >= n ? n - 1e-12*n : x;
}

static void advect(grid *g, zflip_particle *p, double h)
{
    zflip_particle mid = *p;
    for (int a=0; a<g->dim; ++a)
        mid.x[a] = bound(p->x[a]+.5*h*transfer(g,p,a,trace),g->extent[a]);
    for (int a=0; a<g->dim; ++a)
        p->x[a] = bound(p->x[a]+h*transfer(g,&mid,a,trace),g->extent[a]);
}

static unsigned steps(grid *g, double dt)
{
    double speed = 0;
    for (int a=0; a<g->dim; ++a)
        for (size_t i=0; i<g->out.count; ++i) {
            double v = fabs(g->out.velocity[a][i]);
            if (!isfinite(v)) return 0;
            if (v > speed) speed = v;
        }
    double travel = 2*speed*dt;
    return travel < 4096 ? 1+(unsigned)travel : 0;
}

static bool buffers(size_t size, zflip_particle *p, size_t n, double *arena, size_t length)
{
    if (!size || !arena || length < size || length > SIZE_MAX/sizeof(double)) return false;
    if (!p || !n || n > SIZE_MAX/sizeof(*p)) return false;
    return separate(p,n*sizeof(*p),arena,length*sizeof(double));
}

zflip_result zflip_step(zflip_config c, zflip_particle *p, size_t n,
                        double dt, double *arena, size_t length)
{
    size_t size = zflip_size(c);
    zflip_result fail = {0};
    if (!buffers(size,p,n,arena,length) || !(dt >= 0 && dt <= 1e6)) return fail;
    grid g = layout(c,arena,size/planes);
    for (size_t i=0; i<n; ++i) if (!valid(&g,p+i)) return fail;
    for (size_t i=0; i<size; ++i) arena[i] = 0;
    for (size_t i=0; i<n; ++i) deposit(&g,p+i);
    normalize(&g);
    if (dt && !zflip_project(&g,dt)) return fail;
    unsigned m = steps(&g,dt);
    if (!m) return fail;
    for (size_t i=0; i<n; ++i) {
        for (int a=0; a<g.dim; ++a) p[i].v[a] = transfer(&g,p+i,a,gather);
        if (dt) for (unsigned j=0; j<m; ++j) advect(&g,p+i,dt/m);
    }
    g.out.ok = true;
    return g.out;
}
