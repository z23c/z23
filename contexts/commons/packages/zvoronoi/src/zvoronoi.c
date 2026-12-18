/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvoronoi/zvoronoi.h"
#include <math.h>
#include <string.h>

static bool overlap(const zv_input *in, const void *out, size_t bytes)
{
    uintptr_t a = (uintptr_t)in, b = (uintptr_t)out;
    return !in || !out || (a <= b ? b - a < sizeof *in : a - b < bytes);
}

static zv_point sub(zv_point a, zv_point b)
{
    return (zv_point){a.x - b.x, a.y - b.y};
}

static double cross(zv_point a, zv_point b)
{
    return a.x * b.y - a.y * b.x;
}

static double dot(zv_point a, zv_point b)
{
    return a.x * b.x + a.y * b.y;
}

static bool same(zv_point a, zv_point b)
{
    return a.x == b.x && a.y == b.y;
}

static bool valid(zv_point p)
{
    return fabs(p.x) <= 1e50 && fabs(p.y) <= 1e50;
}

static bool samples(const zv_input *in, bool weighted)
{
    if (!in->count || in->count > ZV_SITES) return false;
    for (size_t i = 0; i < in->count; ++i) {
        zv_site a = in->sites[i];
        if (!valid(a.p) || !(fabs(a.weight) <= 1e100)) return false;
        if (!weighted && a.weight != 0) return false;
        for (size_t j = 0; j < i; ++j)
            if (same(a.p, in->sites[j].p)) return false;
    }
    return true;
}

static int winding(const zv_input *in)
{
    size_t n = in->corners;
    if (n < 3 || n > ZV_DOMAIN) return 0;
    for (size_t i = 0; i < n; ++i)
        if (!valid(in->domain[i])) return 0;
    const zv_point *p = in->domain;
    int sign = cross(sub(p[1],p[0]),sub(p[2],p[0])) > 0 ? 1 : -1;
    for (size_t i = 0; i < n; ++i) {
        zv_point a = in->domain[i], d = sub(in->domain[(i+1)%n], a);
        for (size_t j = 2; j < n; ++j)
            if (sign * cross(d, sub(in->domain[(i+j)%n], a)) <= 0) return 0;
    }
    return sign;
}

static bool append(zv_cell *c, zv_point p, int edge)
{
    if (c->count && same(p, c->vertex[c->count-1])) return true;
    if (c->count == ZV_VERTICES) return false;
    c->incoming[c->count] = edge;
    c->vertex[c->count++] = p;
    return true;
}

static zv_point intersection(zv_point a, zv_point b, double u, double v)
{
    if (fabs(u) > fabs(v)) {
        zv_point tmp = a;
        a = b;
        b = tmp;
        double t = u;
        u = v;
        v = t;
    }
    double t = u / (u - v);
    return (zv_point){a.x + t*(b.x-a.x), a.y + t*(b.y-a.y)};
}

/* Keep points whose squared distance less weight favors a over b. */
static bool clip(zv_cell *c, zv_site a, zv_site b, int edge)
{
    if (!c->count) return true;
    zv_cell next = {0};
    zv_point d = sub(b.p, a.p), p = c->vertex[c->count-1];
    double h = (dot(d,d) + (a.weight - b.weight)) * 0.5;
    double u = h - dot(d, sub(p,a.p));
    for (size_t i = 0; i < c->count; ++i) {
        zv_point r = c->vertex[i];
        double v = h - dot(d, sub(r,a.p));
        if ((u < 0) != (v < 0)) {
            int label = u < 0 ? edge : c->incoming[i];
            zv_point cut = intersection(p,r,u,v);
            if (u == 0 || v == 0) cut = u == 0 ? p : r;
            else if (fabs(d.x) >= fabs(d.y))
                cut.x = a.p.x + (h - d.y*(cut.y-a.p.y))/d.x;
            else
                cut.y = a.p.y + (h - d.x*(cut.x-a.p.x))/d.y;
            if (!append(&next, cut, label)) return false;
        }
        if (v >= 0 && !append(&next, r, c->incoming[i])) return false;
        p = r;
        u = v;
    }
    if (next.count > 1 && same(next.vertex[0], next.vertex[next.count-1]))
        next.incoming[0] = next.incoming[--next.count];
    *c = next;
    return true;
}

static bool partition(const zv_input *in, size_t i, zv_cell *c)
{
    for (size_t j = 0; j < in->count; ++j)
        if (i != j && !clip(c, in->sites[i], in->sites[j], (int)j)) return false;
    return true;
}

/* Integrate first and second moments in a triangle fan. */
static double measure(zv_cell *c, zv_point site)
{
    if (c->count < 3) {
        c->count = 0;
        return 0;
    }
    zv_point o = c->vertex[0], s = sub(o,site), m = {0};
    double energy = 0;
    for (size_t j = 2; j < c->count; ++j) {
        zv_point p = c->vertex[j-1], q = c->vertex[j];
        zv_point a = sub(p,o), b = sub(q,o);
        double area = cross(a,b)*0.5;
        c->area += area;
        m.x += area*(a.x+b.x);
        m.y += area*(a.y+b.y);
        a = sub(p,site);
        b = sub(q,site);
        energy += area*(dot(a,a)+dot(b,b)+dot(s,s)+dot(a,b)+dot(a,s)+dot(b,s))/6;
    }
    if (c->area > 0)
        c->centroid = (zv_point){o.x + m.x/(3*c->area), o.y + m.y/(3*c->area)};
    else c->count = 0;
    return energy;
}

static uint64_t mix(uint64_t h, uint64_t word)
{
    for (int i = 0; i < 8; ++i) {
        h = (h ^ (word & 255)) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return h;
}

static uint64_t bits(double x)
{
    uint64_t word;
    static_assert(sizeof word == sizeof x);
    memcpy(&word, &x, sizeof word);
    return x == 0 ? 0 : word;
}

bool zv_build(const zv_input *in, zv_diagram *out)
{
    if (overlap(in, out, sizeof *out) || !samples(in,true)) return false;
    int sign = winding(in);
    if (!sign) return false;
    memset(out, 0, sizeof *out);
    uint64_t h = mix(UINT64_C(14695981039346656037), in->count);
    for (size_t i = 0; i < in->count; ++i) {
        zv_cell *c = &out->cells[i];
        for (size_t j = 0; j < in->corners; ++j)
            if (!append(c, in->domain[sign > 0 ? j : in->corners-1-j], ZV_BOUNDARY)) return false;
        if (!partition(in,i,c)) return false;
        zv_site a = in->sites[i];
        out->energy += measure(c,a.p);
        if (c->area < 0) return false;
        h = mix(mix(mix(h,bits(a.p.x)),bits(a.p.y)),bits(a.weight));
        h = mix(h,c->count);
        for (size_t j = 0; j < c->count; ++j) {
            h = mix(mix(h,bits(c->vertex[j].x)),bits(c->vertex[j].y));
            h = mix(h,(uint64_t)c->incoming[j]);
        }
    }
    out->digest = h;
    return true;
}

bool zv_lloyd(zv_input *in, zv_diagram *scratch)
{
    if (!in || !samples(in,false) || !zv_build(in,scratch)) return false;
    for (size_t i = 0; i < in->count; ++i)
        if (!scratch->cells[i].count) return false;
    for (size_t i = 0; i < in->count; ++i)
        in->sites[i].p = scratch->cells[i].centroid;
    return true;
}

/* A supporting line through q gives either a hull segment or an exterior query. */
static int boundary(const zv_input *in, zv_point q, double *value)
{
    for (size_t i = 0; i < in->count; ++i) {
        zv_point a = sub(in->sites[i].p,q);
        bool left = false, right = false;
        size_t lo = in->count, hi = in->count;
        double u = INFINITY, v = INFINITY;
        for (size_t j = 0; j < in->count; ++j) {
            zv_point b = sub(in->sites[j].p,q);
            double side = cross(a,b), t = dot(a,b);
            if (side > 0) left = true;
            else if (side < 0) right = true;
            else if (t > 0 && t < u) {
                lo = j;
                u = t;
            } else if (t < 0 && -t < v) {
                hi = j;
                v = -t;
            }
        }
        if (left && right) continue;
        if (!isfinite(u+v)) return -1;
        *value = (v*in->sites[lo].value + u*in->sites[hi].value)/(u+v);
        return 1;
    }
    return 0;
}

/* Expand until no artificial edge remains. */
static bool query_cell(const zv_input *in, zv_point q, zv_cell *c)
{
    double r = 0;
    for (size_t i = 0; i < in->count; ++i) {
        zv_point d = sub(in->sites[i].p,q);
        if (fabs(d.x) > r) r = fabs(d.x);
        if (fabs(d.y) > r) r = fabs(d.y);
    }
    for (; r > 0 && r < 1e70; r *= 2) {
        *c = (zv_cell){.count=4, .incoming={-1,-1,-1,-1},
            .vertex={{q.x-r,q.y-r},{q.x+r,q.y-r},{q.x+r,q.y+r},{q.x-r,q.y+r}}};
        for (size_t i = 0; i < in->count; ++i)
            if (!clip(c,(zv_site){.p=q},in->sites[i],(int)i)) return false;
        bool bounded = true;
        for (size_t i = 0; i < c->count; ++i)
            if (c->incoming[i] < 0) bounded = false;
        if (bounded) return c->count >= 3;
    }
    return false;
}


/* Align a nearly collinear pair with the x axis so a distant Voronoi
   vertex retains its transverse coordinate. */
static void align_pair(zv_input *in, zv_point *q)
{
    double best = 1e-5;
    zv_point origin = {0}, axis = {1,0};
    for (size_t i = 0; i < in->count; ++i) {
        zv_point a = sub(in->sites[i].p,*q);
        for (size_t j = 0; j < i; ++j) {
            zv_point b = sub(in->sites[j].p,*q);
            double t = -dot(a,b);
            if (t > 0 && fabs(cross(a,b)) < best*t) {
                best = fabs(cross(a,b))/t;
                origin = in->sites[j].p;
                axis = sub(in->sites[i].p,origin);
            }
        }
    }
    double scale = fabs(axis.x)+fabs(axis.y);
    for (size_t i = 0; i <= in->count; ++i) {
        zv_point *p = i == in->count ? q : &in->sites[i].p;
        zv_point v = sub(*p,origin);
        *p = (zv_point){dot(axis,v)/scale,cross(axis,v)/scale};
    }
}

static void normalize(zv_input *in, zv_point q)
{
    double scale = 0;
    for (size_t i = 0; i < in->count; ++i) {
        zv_point d = sub(in->sites[i].p,q);
        in->sites[i].p = d;
        if (fabs(d.x) > scale) scale = fabs(d.x);
        if (fabs(d.y) > scale) scale = fabs(d.y);
    }
    for (size_t i = 0; i < in->count; ++i) {
        in->sites[i].p.x /= scale;
        in->sites[i].p.y /= scale;
    }
}

bool zv_sibson(const zv_input *in, zv_point q, double *value)
{
    if (overlap(in,value,sizeof *value) || !valid(q) || !samples(in,false)) return false;
    for (size_t i = 0; i < in->count; ++i)
        if (!(fabs(in->sites[i].value) <= 1e100)) return false;
    for (size_t i = 0; i < in->count; ++i) {
        if (same(in->sites[i].p,q)) {
            *value = in->sites[i].value;
            return true;
        }
    }
    zv_input local = {.count=in->count};
    memcpy(local.sites,in->sites,in->count*sizeof(zv_site));
    normalize(&local,q);
    in = &local;
    q = (zv_point){0};
    int side = boundary(in,q,value);
    if (side) return side > 0;
    align_pair(&local,&q);
    zv_cell cell;
    if (!query_cell(in,q,&cell)) return false;
    double total = 0, sum = 0;
    for (size_t i = 0; i < in->count; ++i) {
        zv_cell stolen = cell;
        if (!partition(in,i,&stolen)) return false;
        measure(&stolen,q);
        if (stolen.area > 0) {
            total += stolen.area;
            sum += stolen.area * in->sites[i].value;
        }
    }
    if (!(total > 0) || !isfinite(sum)) return false;
    *value = sum / total;
    return true;
}
