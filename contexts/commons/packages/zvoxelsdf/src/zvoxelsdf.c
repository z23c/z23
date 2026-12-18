/* Copyright 2026 Rhett Creighton.
 * Sparse brick construction and signed distance sampling. */
#include "zvoxelsdf/zvoxelsdf.h"
#include <math.h>

static bool finite3(zv_vec p)
{
    return isfinite(p.x) && isfinite(p.y) && isfinite(p.z);
}

double zv_sphere(zv_vec p, zv_vec c, double radius)
{
    if (!finite3(p) || !finite3(c) || !isfinite(radius) || radius < 0) return NAN;
    return hypot(hypot(p.x-c.x, p.y-c.y), p.z-c.z) - radius;
}

double zv_box(zv_vec p, zv_vec c, zv_vec e)
{
    if (!finite3(p) || !finite3(c) || !finite3(e) ||
        e.x < 0 || e.y < 0 || e.z < 0) return NAN;
    double x = fabs(p.x-c.x)-e.x, y = fabs(p.y-c.y)-e.y, z = fabs(p.z-c.z)-e.z;
    double outside = hypot(hypot(fmax(x,0), fmax(y,0)), fmax(z,0));
    return outside + fmin(0, fmax(x, fmax(y,z)));
}

double zv_union(double a, double b, double k)
{
    if (!isfinite(a) || !isfinite(b) || !isfinite(k) || k < 0) return NAN;
    double gap = fabs(a-b);
    if (gap >= k) return fmin(a,b);
    double h = 1 - gap/k;
    return fmin(a,b) - 0.25*k*h*h;
}

double zv_intersection(double a, double b, double k)
{
    return -zv_union(-a,-b,k);
}

double zv_subtract(double a, double b, double k)
{
    return zv_intersection(a,-b,k);
}

static bool disjoint(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (n > UINTPTR_MAX-x || m > UINTPTR_MAX-y) return false;
    return x <= y ? y-x >= n : x-y >= m;
}

static bool layout(zv_grid *g, zv_spec s)
{
    if (!g || !s.pages || !s.pool || !s.field || !s.nx || !s.ny || !s.nz)
        return false;
    if (s.page_count > SIZE_MAX/sizeof(*s.pages) ||
        s.capacity > SIZE_MAX/sizeof(*s.pool) || s.capacity >= UINT32_MAX ||
        s.nx > s.page_count/s.ny/s.nz) return false;
    size_t n = s.page_count*sizeof(*s.pages), m = s.capacity*sizeof(*s.pool);
    return disjoint(g,sizeof(*g),s.pages,n) && disjoint(g,sizeof(*g),s.pool,m)
        && disjoint(s.pages,n,s.pool,m);
}

static bool fill(zv_grid *g, size_t i, zv_vec p)
{
    zv_spec s = g->spec;
    zv_vec center = {p.x+4,p.y+4,p.z+4};
    double d = s.field(center,s.context);
    if (!isfinite(d)) return false;
    /* The enclosing cube includes the high interpolation faces. */
    if (fabs(d)/s.lipschitz > 8) {
        s.pages[i] = d > 0 ? 0 : UINT32_MAX;
        return true;
    }
    if (g->used >= s.capacity) return false;
    zv_brick *brick = s.pool + g->used;
    for (unsigned j = 0; j < 512; ++j) {
        zv_vec q = {p.x+j%8, p.y+j/8%8, p.z+j/64};
        double v = s.field(q,s.context);
        if (!isfinite(v)) return false;
        brick->d[j] = v;
    }
    s.pages[i] = (uint32_t)++g->used;
    return true;
}

bool zv_build(zv_grid *g, zv_spec s)
{
    if (!layout(g,s) || !isfinite(s.lipschitz) || s.lipschitz <= 0 ||
        s.nx > UINT32_MAX/8 || s.ny > UINT32_MAX/8 || s.nz > UINT32_MAX/8)
        return false;
    *g = (zv_grid){.spec = s};
    for (size_t i = 0; i < s.nx*s.ny*s.nz; ++i) {
        zv_vec p = {8.0*(i%s.nx),8.0*(i/s.nx%s.ny),8.0*(i/s.nx/s.ny)};
        if (!fill(g,i,p)) {
            *g = (zv_grid){0};
            return false;
        }
    }
    return true;
}

static double node(const zv_grid *g, size_t x, size_t y, size_t z)
{
    const zv_spec *s = &g->spec;
    size_t i = x/8 + s->nx*(y/8 + s->ny*(z/8));
    uint32_t page = s->pages[i];
    if (!page || page == UINT32_MAX)
        return s->field((zv_vec){(double)x,(double)y,(double)z},s->context);
    if (page > g->used) return NAN;
    return s->pool[page-1].d[x%8 + 8*(y%8 + 8*(z%8))];
}

static double mix(double a, double b, double t)
{
    return (1-t)*a + t*b;
}

double zv_sample(const zv_grid *g, zv_vec p)
{
    if (!g || !g->spec.field || !finite3(p)) return NAN;
    const zv_spec *s = &g->spec;
    if (p.x < 0 || p.y < 0 || p.z < 0 || p.x > 8*s->nx-1 ||
        p.y > 8*s->ny-1 || p.z > 8*s->nz-1) return NAN;
    size_t x = (size_t)p.x, y = (size_t)p.y, z = (size_t)p.z;
    double row[4];
    for (unsigned i = 0; i < 4; ++i) {
        size_t j = y + (i%2 && p.y > y), k = z + (i/2 && p.z > z);
        row[i] = mix(node(g,x,j,k),node(g,x+(p.x>x),j,k),p.x-x);
    }
    return mix(mix(row[0],row[1],p.y-y),mix(row[2],row[3],p.y-y),p.z-z);
}

zv_vec zv_normal(const zv_grid *g, zv_vec p, double h)
{
    zv_vec invalid = {NAN,NAN,NAN};
    if (!isfinite(h) || h <= 0) return invalid;
    double x = zv_sample(g,(zv_vec){p.x+h,p.y,p.z}) - zv_sample(g,(zv_vec){p.x-h,p.y,p.z});
    double y = zv_sample(g,(zv_vec){p.x,p.y+h,p.z}) - zv_sample(g,(zv_vec){p.x,p.y-h,p.z});
    double z = zv_sample(g,(zv_vec){p.x,p.y,p.z+h}) - zv_sample(g,(zv_vec){p.x,p.y,p.z-h});
    double len = hypot(hypot(x,y),z);
    if (!isfinite(len) || len == 0) return invalid;
    return (zv_vec){x/len,y/len,z/len};
}
