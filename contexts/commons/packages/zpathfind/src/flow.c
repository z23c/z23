/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* Unit edge weights put the next distance layer at the tail of the queue. */
static void visit(zp_flow *f, size_t *tail, size_t a, size_t b, zp_point dir)
{
    if (isfinite(f[b].cost)) return;
    f[b].cost = f[a].cost+1;
    f[b].direction = dir;
    f[(*tail)++].queued = b;
}

static void spread(zp_grid g, zp_flow *f, size_t tail)
{
    size_t w = g.width, n = cells(g);
    for (size_t i = 0; i < tail; ++i) {
        size_t a = f[i].queued;
        if (a%w && !g.walls[a-1]) visit(f,&tail,a,a-1,(zp_point){1,0});
        if (a%w+1 < w && !g.walls[a+1]) visit(f,&tail,a,a+1,(zp_point){-1,0});
        if (a >= w && !g.walls[a-w]) visit(f,&tail,a,a-w,(zp_point){0,1});
        if (a+w < n && !g.walls[a+w]) visit(f,&tail,a,a+w,(zp_point){0,-1});
    }
}

bool zp_integrate(zp_grid g, const size_t *goals, size_t count,
                  zp_flow *f, size_t cap)
{
    zp_span work = {f,cap,sizeof *f}, input = {goals,count,sizeof *goals};
    size_t n = cells(g);
    if (!buffers(g,work,input) || count > n) return false;
    for (size_t i = 0; i < count; ++i)
        if (goals[i] >= n || g.walls[goals[i]]) return false;
    for (size_t i = 0; i < n; ++i) f[i] = (zp_flow){.cost=INFINITY};
    size_t tail = 0;
    for (size_t i = 0; i < count; ++i) {
        size_t a = goals[i];
        if (!f[a].cost) continue;
        f[a].cost = 0;
        f[tail++].queued = a;
    }
    spread(g,f,tail);
    return true;
}

static zp_point blend(zp_grid g, const zp_flow *f, zp_point p)
{
    zp_point v = {0,0};
    double x = floor(p.x), y = floor(p.y);
    for (int j = 0; j <= 1; ++j) {
        if (y+j < 0 || y+j >= g.height) continue;
        for (int i = 0; i <= 1; ++i) {
            if (x+i < 0 || x+i >= g.width) continue;
            zp_point d = f[(size_t)(y+j)*g.width+(size_t)(x+i)].direction;
            double weight = (1-fabs(p.x-(x+i)))*(1-fabs(p.y-(y+j)));
            v.x += weight*d.x;
            v.y += weight*d.y;
        }
    }
    return v;
}

/* Keep the blended ray inside the chosen exit face with room for a step. */
static zp_point guarded(zp_point d, zp_point offset, zp_point v)
{
    double forward = d.x*v.x + d.y*v.y;
    double along = d.x*offset.x + d.y*offset.y;
    double side = d.x*offset.y - d.y*offset.x;
    double lateral = d.x*v.y - d.y*v.x;
    if (forward >= 0.25 && fabs(side + (0.5-along)*lateral/forward) <= 0.35)
        return v;
    return (zp_point){d.x-offset.x,d.y-offset.y};
}

bool zp_steer(zp_grid g, const zp_flow *f, size_t cap, zp_point p, zp_point *out)
{
    zp_span field = {f,cap,sizeof *f}, result = {out,1,sizeof *out};
    if (!buffers(g,field,result)) return false;
    double x = floor(p.x+0.5), y = floor(p.y+0.5);
    if (!(x >= 0 && x < g.width && y >= 0 && y < g.height)) return false;
    size_t a = (size_t)y*g.width+(size_t)x;
    if (g.walls[a] || !isfinite(f[a].cost)) return false;
    zp_point offset = {p.x-x,p.y-y};
    zp_point v = {-offset.x,-offset.y};
    if (f[a].cost)
        v = guarded(f[a].direction,offset,blend(g,f,p));
    double len = hypot(v.x,v.y);
    if (!isfinite(len)) return false;
    *out = len ? (zp_point){v.x/len,v.y/len} : (zp_point){0,0};
    return true;
}
