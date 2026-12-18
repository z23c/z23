/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcrowdsim/zcrowdsim.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

typedef zcrowdsim_vec Vec;
typedef zcrowdsim_agent Agent;
typedef zcrowdsim_wall Wall;
typedef zcrowdsim_config Config;
typedef zcrowdsim_workspace Work;
typedef zcrowdsim_stats Stats;

static uint64_t digest = UINT64_C(14695981039346656037);
static const Config config = {0.05, 5, 12};

static void record(double x)
{
    uint64_t q = (uint64_t)(int64_t)llround(x*10000);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (q & 255)) * UINT64_C(1099511628211);
        q >>= 8;
    }
}

static Stats run(Agent *a, size_t n, const Wall *walls, size_t nw, size_t steps)
{
    Vec next[8];
    zcrowdsim_plane lines[20];
    Stats stats;
    Work work = {next, 8, lines, 20};
    assert(zcrowdsim_run(a, n, walls, nw, config, steps, work, &stats));
    assert(stats.completed == steps);
    for (size_t i = 0; i < n; ++i) {
        Vec v = a[i].velocity;
        assert(isfinite(v.x) && isfinite(v.y));
        assert(hypot(v.x, v.y) <= a[i].max_speed);
        record(v.x);
        record(v.y);
    }
    return stats;
}

static const Vec compass[] = {
    {1,0}, {-1,0}, {0,1}, {0,-1},
    {0.7071067811865476,0.7071067811865476},
    {-0.7071067811865476,-0.7071067811865476},
    {0.7071067811865476,-0.7071067811865476},
    {-0.7071067811865476,0.7071067811865476}
};

static void crossing(size_t n)
{
    Agent a[8];
    Vec goal[8];
    for (size_t i = 0; i < n; ++i) {
        Vec u = compass[i];
        a[i] = (Agent){{4*u.x,4*u.y}, {-u.x,-u.y}, {0,0}, 0.25, 1};
        goal[i] = (Vec){-4*u.x,-4*u.y};
    }
    for (unsigned step = 0; step < 400; ++step) {
        for (size_t i = 0; i < n; ++i) {
            double x = goal[i].x-a[i].position.x, y = goal[i].y-a[i].position.y;
            double scale = 1/fmax(config.dt, hypot(x,y));
            a[i].preferred = (Vec){x*scale,y*scale};
        }
        Stats s = run(a, n, NULL, 0, 1);
        assert(s.min_distance >= 0.5-1e-6 && s.min_clearance >= -1e-6);
    }
    for (size_t i = 0; i < n; ++i)
        assert(hypot(goal[i].x-a[i].position.x, goal[i].y-a[i].position.y) < 1e-6);
}

static void corridor(void)
{
    Wall walls[] = {{{-1,0},{12,0}}, {{12,2},{-1,2}}};
    Agent a = {{0,0.5},{0,0},{1,-1},0.25,2};
    for (int i = 0; i < 200; ++i) {
        double y = a.position.y;
        run(&a, 1, walls, 2, 1);
        assert(a.position.y >= 0.25);
        assert(fabs(a.velocity.x-1) < 1e-12);
        assert(fabs(a.velocity.y-(0.25-y)/5) < 1e-12);
    }
    assert(fabs(a.position.x-10) < 1e-10 && a.position.y < 0.284);
    a.position = (Vec){13,0.25};
    run(&a, 1, walls, 2, 1);
    assert(a.velocity.y == -1);
}

static void crowded(void)
{
    Agent a[7] = {{{0,0},{0,0},{1,0},0.5,0.3}};
    for (int i = 1; i <= 6; ++i) {
        double angle = (i-1)*acos(-1)/3;
        a[i] = (Agent){{0.6*cos(angle),0.6*sin(angle)},{0,0},{0,0},0.5,0.3};
    }
    Stats s = run(a, 7, NULL, 0, 1);
    assert(s.fallbacks == 7 && s.stalled == 1);
    assert(hypot(a[0].velocity.x,a[0].velocity.y) < 1e-12);
    for (int i = 0; i < 50; ++i) run(a, 7, NULL, 0, 1);
}

static void pairs(void)
{
    Agent a[] = {{{0,0},{0,0},{1,0},0.5,2}, {{6,0},{0,0},{-1,0},0.5,2}};
    run(a, 2, NULL, 0, 1);
    assert(fabs(a[0].velocity.x-0.5) < 1e-14 && fabs(a[1].velocity.x+0.5) < 1e-14);
    a[0] = (Agent){{0,0},{1,0},{1,0},0.5,2};
    a[1] = (Agent){{2,0},{-1,0},{-1,0},0.5,2};
    run(a, 2, NULL, 0, 1);
    assert(fabs(a[0].velocity.x-0.75) < 1e-14);
    assert(fabs(a[0].velocity.y+sqrt(3.0)/4) < 1e-14);
    a[0] = (Agent){{0,0},{0,0},{0,0},0.5,2};
    a[1] = a[0];
    a[1].position.x = 0.9;
    run(a, 2, NULL, 0, 1);
    assert(fabs(a[1].position.x-a[0].position.x-1) < 1e-12);
    a[1] = a[0] = (Agent){{0,0},{0,0},{0,0},0.5,10};
    run(a, 2, NULL, 0, 1);
    assert(a[1].position.x-a[0].position.x == 1);
}

static void minimax(void)
{
    /* Opposing walls demand x >= 2 and x <= -1. Equal deficits give 0.5. */
    Wall walls[] = {{{-0.4,-1},{-0.4,1}}, {{0.45,-1},{0.45,1}}};
    Agent a = {{0,0},{0,0},{-1,0},0.5,1};
    Stats s = run(&a, 1, walls, 2, 1);
    assert(s.fallbacks == 1 && fabs(a.velocity.x-0.5) < 1e-12);
}

static void guards(void)
{
    Agent a = {{0,0},{0,0},{3,4},0.5,2.5};
    run(&a, 1, NULL, 0, 4);
    assert(a.velocity.x == 1.5 && a.velocity.y == 2);
    a.preferred = (Vec){0.25,-0.5};
    run(&a, 1, NULL, 0, 1);
    assert(a.velocity.x == 0.25 && a.velocity.y == -0.5);
    Vec next;
    Stats s;
    Work w = {&next,1,NULL,0};
    Wall wall = {{1,0},{1,2}};
    assert(!zcrowdsim_run(NULL,1,NULL,0,config,1,w,&s));
    assert(!zcrowdsim_run(&a,1,NULL,0,config,1,w,NULL));
    assert(!zcrowdsim_run(&a,1,NULL,1,config,1,w,&s));
    assert(!zcrowdsim_run(&a,1,&wall,1,config,1,w,&s));
    assert(!zcrowdsim_run(&a,SIZE_MAX,NULL,0,config,1,w,&s));
    assert(!zcrowdsim_run(&a,1,NULL,0,config,1,(Work){0},&s));
    w.next = &a.velocity;
    assert(!zcrowdsim_run(&a,1,NULL,0,config,1,w,&s));
    w.next = &next;
    Agent pair[] = {a,a};
    pair[1].position.x = 2;
    pair[0].preferred = (Vec){1,0};
    pair[1].preferred = (Vec){-1,0};
    Vec velocities[2];
    zcrowdsim_plane planes[2];
    Work both = {velocities,2,planes,2};
    Config near = config;
    near.neighbor_radius = 1;
    assert(zcrowdsim_run(pair,2,NULL,0,near,1,both,&s));
    assert(pair[0].velocity.x == 1 && pair[1].velocity.x == -1);
    assert(!zcrowdsim_run(pair,2,NULL,0,near,SIZE_MAX,both,&s));
    both.plane_capacity = SIZE_MAX;
    assert(!zcrowdsim_run(pair,2,NULL,0,near,1,both,&s));
    a.max_speed = 2*DBL_TRUE_MIN;
    a.preferred = (Vec){1,0.32};
    run(&a, 1, NULL, 0, 1);
    a.preferred.x = NAN;
    assert(!zcrowdsim_run(&a,1,NULL,0,config,1,w,&s));
    a.preferred.x = DBL_MAX;
    assert(!zcrowdsim_run(&a,1,NULL,0,config,1,w,&s));
}

int main(void)
{
    guards();
    pairs();
    corridor();
    minimax();
    crowded();
    crossing(2);
    crossing(8);
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
