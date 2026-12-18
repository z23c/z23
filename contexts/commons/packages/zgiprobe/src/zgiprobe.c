/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgiprobe/zgiprobe.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

typedef zgi_vec Vec;
typedef zgi_rgba Color;
typedef zgi_result Result;
typedef zgi_grid Grid;

static bool bounded(double x) { return x >= 0 && x <= DBL_MAX / 64; }

bool zgi_init(Grid *g, zgi_brick *pool, size_t capacity, unsigned depth, double size)
{
    if (!g || !pool || !capacity || capacity > SIZE_MAX / sizeof *pool) return false;
    if (!depth || depth > 15 || !(size >= DBL_MIN && size <= DBL_MAX / 65536)) return false;
    uintptr_t a = (uintptr_t)g, b = (uintptr_t)pool;
    if (a <= b ? b - a < sizeof *g : a - b < capacity * sizeof *pool) return false;
    *g = (Grid){pool, capacity, 1, depth, size, false};
    pool[0] = (zgi_brick){0};
    return true;
}

static unsigned slot(unsigned x, unsigned y, unsigned z, unsigned bit)
{
    return ((x >> bit) & 1) | (((y >> bit) & 1) << 1) | (((z >> bit) & 1) << 2);
}

bool zgi_set(Grid *g, unsigned x, unsigned y, unsigned z, Color c)
{
    if (!g || !g->pool || (x | y | z) >= (1u << g->depth)) return false;
    if (!bounded(c.r) || !bounded(c.g) || !bounded(c.b) || !(c.a >= 0 && c.a <= 1))
        return false;
    zgi_brick *p = g->pool;
    for (unsigned k = g->depth - 1; k; --k) {
        size_t *link = &p->child[slot(x,y,z,k)];
        if (!*link) {
            if (g->capacity - g->used < k) return false;
            *link = g->used++;
            g->pool[*link] = (zgi_brick){0};
        }
        p = &g->pool[*link];
    }
    p->voxel[slot(x,y,z,0)] = (Color){c.r*c.a,c.g*c.a,c.b*c.a,c.a};
    g->ready = false;
    return true;
}

static Color add(Color a, Color b, double w)
{
    return (Color){a.r+w*b.r, a.g+w*b.g, a.b+w*b.b, fmin(1, a.a+w*b.a)};
}

static Color child(const Grid *g, const zgi_brick *p, unsigned level, unsigned i, unsigned f)
{
    if (level == 1) return p->voxel[i];
    return p->child[i] ? g->pool[p->child[i]].face[f] : (Color){0};
}

static void reduce(const Grid *g, zgi_brick *p, unsigned level)
{
    if (level > 1)
        for (unsigned i = 0; i < 8; ++i)
            if (p->child[i]) reduce(g, &g->pool[p->child[i]], level-1);
    for (unsigned f = 0; f < 6; ++f) {
        unsigned bit = 1u << (f/2);
        Color sum = {0};
        for (unsigned i = 0; i < 8; ++i) {
            if (i & bit) continue;
            unsigned j = (f & 1) ? i + bit : i;
            Color near = child(g,p,level,j,f), far = child(g,p,level,j^bit,f);
            sum = add(sum, add(near, far, 1-near.a), 0.25);
        }
        p->face[f] = sum;
    }
}

bool zgi_build(Grid *g)
{
    if (!g || !g->pool) return false;
    reduce(g,g->pool,g->depth);
    g->ready = true;
    return true;
}

static Vec scale(Vec a, double s) { return (Vec){a.x*s,a.y*s,a.z*s}; }
static Vec plus(Vec a, Vec b) { return (Vec){a.x+b.x,a.y+b.y,a.z+b.z}; }
static double dot(Vec a, Vec b) { return a.x*b.x+a.y*b.y+a.z*b.z; }

static bool unit(Vec *v)
{
    double m = fmax(fabs(v->x),fmax(fabs(v->y),fabs(v->z)));
    if (!(m > 0 && isfinite(m))) return false;
    Vec u = {v->x/m,v->y/m,v->z/m};
    double n = sqrt(dot(u,u));
    if (!isfinite(n)) return false;
    *v = scale(u,1/n);
    return true;
}

static Color lookup(const Grid *g, unsigned x, unsigned y, unsigned z, unsigned l, Vec d)
{
    const zgi_brick *p = g->pool;
    for (unsigned k = g->depth-l; k > 0; ) {
        unsigned i = slot(x,y,z,--k);
        if (l == 0 && !k) return p->voxel[i];
        if (!p->child[i]) return (Color){0};
        p = &g->pool[p->child[i]];
    }
    Color c = add((Color){0}, p->face[d.x<0], d.x*d.x);
    c = add(c,p->face[2+(d.y<0)],d.y*d.y);
    return add(c,p->face[4+(d.z<0)],d.z*d.z);
}

typedef struct { unsigned i[2]; double w[2]; } Axis;

static Axis axis(double x, unsigned l, unsigned last)
{
    double u = fmin(last,fmax(0,x/(1u<<l)-0.5));
    unsigned i = (unsigned)u;
    double t = u-i;
    return (Axis){{i,i+(i<last)},{1-t,t}};
}

static Color linear(const Grid *g, Vec p, Vec d, unsigned l)
{
    unsigned last = (1u << (g->depth-l))-1;
    Axis x = axis(p.x,l,last), y = axis(p.y,l,last), z = axis(p.z,l,last);
    Color c = {0};
    for (unsigned i = 0; i < 8; ++i) {
        unsigned a = i&1, b = (i>>1)&1, k = i>>2;
        double w = x.w[a]*y.w[b]*z.w[k];
        if (w) c = add(c,lookup(g,x.i[a],y.i[b],z.i[k],l,d),w);
    }
    return c;
}

static Color filter(const Grid *g, Vec p, Vec d, double mip)
{
    double u = fmax(0,fmin(g->depth,mip));
    unsigned l = (unsigned)u;
    Color c = linear(g,p,d,l);
    if (u == l) return c;
    return add(add((Color){0},c,1-(u-l)),linear(g,p,d,l+1),u-l);
}

static bool inside(Vec p, double n)
{
    return p.x>=0 && p.y>=0 && p.z>=0 && p.x<n && p.y<n && p.z<n;
}

static double clamp(double x, double extent) { return fmin(extent,fmax(0,x)); }

Result zgi_sample(const Grid *g, Vec p, Vec d, double mip)
{
    if (!g || !g->ready || !unit(&d) || !isfinite(mip)) return (Result){0};
    if (!isfinite(p.x) || !isfinite(p.y) || !isfinite(p.z)) return (Result){0};
    double n = g->size*(1u<<g->depth);
    p = (Vec){clamp(p.x,n)/g->size,clamp(p.y,n)/g->size,clamp(p.z,n)/g->size};
    return (Result){filter(g,p,d,mip),0,true};
}

typedef struct { double t; Color c; Vec cell; } Hit;

static double boundary(double p, double d, int i, double end)
{
    double delta = fabs(i+(d>0)-p);
    if (!d || delta >= fabs(d)*end) return end;
    return delta/fabs(d);
}

/* Visit each crossed cell so a large footprint cannot skip an opaque surface. */
static Hit first(const Grid *g, Vec p, Vec d, double end)
{
    int x = (int)p.x, y = (int)p.y, z = (int)p.z;
    double t = 0;
    while (t < end && inside((Vec){x,y,z},1u<<g->depth)) {
        double a = boundary(p.x,d.x,x,end), b = boundary(p.y,d.y,y,end);
        double c = boundary(p.z,d.z,z,end);
        double next = fmin(a,fmin(b,c));
        Color v = lookup(g,x,y,z,0,d);
        if (next > t && v.a == 1) return (Hit){t,v,{x,y,z}};
        if (next == a) x += d.x>0 ? 1 : -1;
        if (next == b) y += d.y>0 ? 1 : -1;
        if (next == c) z += d.z>0 ? 1 : -1;
        t = next;
    }
    return (Hit){.t=end};
}

/* Keep both interpolation levels on the visible side of a solid layer. */
static bool crosses(double x, double d, double cell, double width)
{
    if (d > 0) return x+1.5*width > cell+1;
    if (d < 0) return x-1.5*width < cell;
    return false;
}

static double visible_mip(Vec p, Vec d, Hit hit, double mip)
{
    if (!hit.c.a) return mip;
    while (mip > 0) {
        double width = exp2(ceil(mip));
        if (!crosses(p.x,d.x,hit.cell.x,width) && !crosses(p.y,d.y,hit.cell.y,width)
            && !crosses(p.z,d.z,hit.cell.z,width)) break;
        mip = ceil(mip)-1;
    }
    return mip;
}

static void integrate(Result *r, Color c, double distance, double radius)
{
    double w = 1-r->light.a;
    r->ao = fmin(1,r->ao+w*c.a*(1-distance/radius));
    r->light = add(r->light,c,w);
}

Result zgi_trace(const Grid *g, Vec p, Vec d, double angle, double range)
{
    if (!g || !g->ready || !unit(&d) || !isfinite(range) || range <= 0) return (Result){0};
    if (!(angle >= 0 && angle < 3.141592653589793)) return (Result){0};
    double n = 1u<<g->depth;
    if (!inside(p,n*g->size)) return (Result){0};
    p = (Vec){p.x/g->size,p.y/g->size,p.z/g->size};
    double end = fmin(range,2*n*g->size)/g->size;
    double slope = 2*tan(angle*0.5);
    Result r = {.valid=true};
    Hit hit = first(g,p,d,end);
    for (double t = 0.5; t < hit.t && r.light.a < 1; ) {
        Vec q = plus(p,scale(d,t));
        if (!inside(q,n)) break;
        double diameter = fmax(1,t*slope);
        double mip = visible_mip(q,d,hit,log2(diameter));
        integrate(&r,filter(g,q,d,mip),t*g->size,range);
        t += diameter*0.5;
    }
    if (hit.c.a) integrate(&r,hit.c,hit.t*g->size,range);
    return r;
}

static Vec cross(Vec a, Vec b)
{
    return (Vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}

Result zgi_diffuse(const Grid *g, Vec p, Vec n, double range)
{
    if (!unit(&n)) return (Result){0};
    Vec u = cross(n,fabs(n.z)<0.9 ? (Vec){0,0,1} : (Vec){1,0,0});
    if (!unit(&u)) return (Result){0};
    Vec v = cross(n,u);
    Result sum = {.valid=true};
    for (unsigned i = 0; i < 6; ++i) {
        double phi = 1.2566370614359172*i;
        Vec ring = plus(scale(u,cos(phi)),scale(v,sin(phi)));
        Vec d = i ? plus(scale(n,0.5),scale(ring,sqrt(0.75))) : n;
        Result r = zgi_trace(g,p,d,1.0471975511965976,range);
        if (!r.valid) return r;
        double w = i ? 0.15 : 0.25;
        sum.light = add(sum.light,r.light,w);
        sum.ao = fmin(1,sum.ao+w*r.ao);
    }
    return sum;
}

Result zgi_specular(const Grid *g, Vec p, Vec n, Vec view, double aperture, double range)
{
    if (!unit(&n) || !unit(&view) || dot(n,view)<=0) return (Result){0};
    Vec d = plus(scale(n,2*dot(n,view)),scale(view,-1));
    return zgi_trace(g,p,d,aperture,range);
}
