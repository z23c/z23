/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpathfind/zpathfind.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static zp_point center(zp_grid g, size_t id)
{
    return (zp_point){id%g.width,id/g.width};
}

/* Independent closed-box clipping against every occupied square. */
static bool clip(double p, double d, double c, double *lo, double *hi)
{
    if (!d) return fabs(p-c) <= 0.5;
    double a = (c-0.5-p)/d, b = (c+0.5-p)/d;
    *lo = fmax(*lo,fmin(a,b));
    *hi = fmin(*hi,fmax(a,b));
    return *lo <= *hi;
}

static bool clear_segment(zp_grid g, zp_point a, zp_point b)
{
    for (size_t i = 0; i < g.width*g.height; ++i) {
        if (!g.walls[i]) continue;
        zp_point c = center(g,i);
        double lo = 0, hi = 1;
        if (clip(a.x,b.x-a.x,c.x,&lo,&hi) &&
            clip(a.y,b.y-a.y,c.y,&lo,&hi)) return false;
    }
    return true;
}

static double route(zp_grid g, zp_mode mode)
{
    zp_node nodes[240];
    size_t path[240];
    size_t n = zp_search(g,21,218,mode,nodes,240,path,240);
    assert(n >= 2 && path[0] == 21 && path[n-1] == 218);
    assert(zp_clear(g,path,n));
    for (size_t i = 1; i < n; ++i) {
        zp_point a = center(g,path[i-1]), b = center(g,path[i]);
        assert(clear_segment(g,a,b));
        if (mode == ZP_ASTAR) assert(hypot(a.x-b.x,a.y-b.y) <= sqrt(2));
        record(path[i]);
    }
    return zp_length(g,path,n);
}

static void routes(void)
{
    unsigned char walls[240] = {0};
    zp_grid g = {20,12,walls};
    double exact = hypot(17,9);
    double theta = route(g,ZP_THETA);
    assert(fabs(theta-exact) < 1e-12);
    double grid = route(g,ZP_ASTAR);
    assert(theta < grid && fabs(grid-(8+9*sqrt(2))) < 1e-12);
    for (size_t y = 0; y < 9; ++y) {
        walls[20*y+5] = walls[20*y+15] = 1;
        walls[20*(y+3)+10] = 1;
    }
    assert(!zp_visible(g,21,218));
    theta = route(g,ZP_THETA);
    grid = route(g,ZP_ASTAR);
    assert(exact < theta && theta < grid);
    for (size_t a = 0; a < 240; a += 3)
        for (size_t b = 0; b < 240; b += 5)
            assert(zp_visible(g,a,b) == clear_segment(g,center(g,a),center(g,b)));
}

static void corridor(void)
{
    zp_point a = {0,0}, b = {10,0}, p[9];
    zp_portal gates[] = {
        {{1,3},{1,-1}}, {{3,5},{3,3}}, {{4,4},{4,0}},
        {{6,0},{6,-4}}, {{7,-3},{7,-5}}, {{9,1},{9,-3}}
    };
    size_t n = zp_funnel(a,b,gates,6,p,9);
    assert(n == 4);
    const zp_point expected[] = {{0,0},{3,3},{7,-3},{10,0}};
    double length = 0;
    for (size_t i = 0; i < n; ++i) {
        assert(p[i].x == expected[i].x && p[i].y == expected[i].y);
        if (i) length += hypot(p[i].x-p[i-1].x,p[i].y-p[i-1].y);
        record((uint64_t)(p[i].x+10*p[i].y+50));
    }
    assert(fabs(length-(6*sqrt(2)+sqrt(52))) < 1e-12);
    zp_portal line[] = {{{2,1},{2,0}},{{4,0},{4,-1}},{{6,0},{6,-2}}};
    assert(zp_funnel(a,b,line,3,p,9) == 2);
    line[0] = line[1] = (zp_portal){{2,2},{2,2}};
    assert(zp_funnel(a,b,line,2,p,9) == 3);
    assert(p[1].x == 2 && p[1].y == 2);
    assert(zp_funnel(a,a,NULL,0,p,1) == 1);
    assert(!zp_funnel(a,b,gates,6,p,3));
    assert(!zp_funnel(a,b,gates,6,&gates[0].left,1));
    assert(!zp_funnel(a,b,NULL,1,p,9));
    assert(!zp_funnel(a,b,gates,SIZE_MAX,p,9));
    gates[0].left.x = NAN;
    assert(!zp_funnel(a,b,gates,1,p,9));
}

enum { W = 15, N = W*13, GOAL = 6*W+7 };

static void walk(zp_grid g, const zp_flow *field, size_t id)
{
    zp_point p = center(g,id), target = center(g,GOAL);
    for (int i = 0; i < 2000; ++i) {
        zp_point v;
        assert(zp_steer(g,field,N,p,&v));
        double r = hypot(target.x-p.x,target.y-p.y);
        if (r < 1e-10) {
            assert(id == GOAL);
            record(i);
            return;
        }
        assert(fabs(hypot(v.x,v.y)-1) < 1e-12);
        double step = fmin(0.1,r);
        zp_point q = {p.x+step*v.x,p.y+step*v.y};
        assert(clear_segment(g,p,q));
        assert(q.x >= -0.5 && q.y >= -0.5 && q.x < W-0.5 && q.y < 12.5);
        size_t next = (size_t)(q.y+0.5)*W+(size_t)(q.x+0.5);
        if (id != next) assert(field[next].cost == field[id].cost-1);
        id = next;
        p = q;
    }
    assert(false);
}

static void crowd(void)
{
    unsigned char walls[N] = {0};
    for (int y = 3; y <= 9; ++y) walls[y*W+4] = walls[y*W+10] = 1;
    for (int x = 4; x <= 10; ++x) walls[9*W+x] = 1;
    walls[1] = walls[W] = 1;
    zp_grid g = {W,13,walls};
    zp_flow f[N];
    size_t goals[] = {GOAL,N-1,GOAL};
    assert(zp_integrate(g,goals,1,f,N));
    zp_point v;
    assert(!zp_steer(g,f,N,(zp_point){0,0},&v));
    assert(zp_steer(g,f,N,center(g,GOAL),&v) && !v.x && !v.y);
    for (size_t i = 0; i < N; ++i) {
        if (!i || walls[i]) assert(isinf(f[i].cost));
        else {
            assert(isfinite(f[i].cost));
            record((uint64_t)f[i].cost);
            walk(g,f,i);
        }
    }
    assert(zp_integrate(g,goals,3,f,N));
    assert(f[N-1].cost == 0 && f[N-2].cost == 1 && f[GOAL].cost == 0);
    assert(!zp_integrate(g,goals,1,f,N-1));
    assert(!zp_integrate(g,NULL,1,f,N));
    assert(!zp_integrate(g,&f[0].queued,1,f,N));
    assert(!zp_integrate(g,(size_t[]){1},1,f,N));
    assert(!zp_steer(g,f,N,(zp_point){NAN,2},&v));
    assert(!zp_steer(g,f,N,(zp_point){2,2},&f[0].direction));
}

static void interpolation(void)
{
    unsigned char walls[9] = {0};
    zp_grid g = {3,3,walls};
    zp_flow f[9];
    size_t goal = 0;
    zp_point v;
    assert(zp_integrate(g,&goal,1,f,9));
    assert(zp_steer(g,f,9,(zp_point){0.8,0.8},&v));
    assert(fabs(v.x+1/sqrt(26)) < 1e-12);
    assert(fabs(v.y+5/sqrt(26)) < 1e-12);
    goal = 8;
    assert(zp_integrate(g,&goal,1,f,9));
    assert(f[0].cost == 4 && !f[8].cost);
}

static void guards(void)
{
    unsigned char walls[] = {0,1,1,0};
    zp_grid g = {2,2,walls};
    zp_node v[4];
    size_t p[4] = {0,3};
    assert(!zp_visible(g,0,3) && isinf(zp_length(g,p,2)));
    assert(!zp_search(g,0,3,ZP_THETA,v,4,p,4));
    assert(!zp_search(g,1,3,ZP_ASTAR,v,4,p,4));
    assert(!zp_search(g,0,2,ZP_THETA,v,4,p,4));
    assert(zp_search(g,3,3,ZP_THETA,v,4,p,1) == 1);
    assert(p[0] == 3 && !zp_length(g,p,1));
    walls[1] = walls[2] = 0;
    assert(!zp_search(g,0,3,ZP_THETA,v,4,p,1));
    assert(!zp_search(g,0,3,ZP_THETA,v,3,p,4));
    assert(!zp_search(g,0,3,ZP_THETA,v,4,&v[1].slot,1));
    assert(!zp_search(g,0,3,ZP_THETA,NULL,4,p,4));
    assert(!zp_search(g,0,3,ZP_THETA,v,4,NULL,4));
    assert(!zp_search(g,0,3,ZP_THETA,v,SIZE_MAX,p,4));
    g.width = SIZE_MAX;
    assert(!zp_search(g,0,3,ZP_THETA,v,4,p,4));
}

int main(void)
{
    routes();
    corridor();
    crowd();
    interpolation();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
