/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zraygrid/zraygrid.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { X = 35, Y = 27, Z = 23, N = X*Y*Z };
static uint8_t cells[N], bricks[9*7*6];
static zr_grid grid = {{X,Y,Z}, cells, N, bricks, sizeof bricks};

static bool intersect(const zr_ray *r, zr_hit *h)
{
    double lo = -INFINITY, hi = INFINITY;
    int face = 0;
    for (int i = 0; i < 3; ++i) {
        double x = r->origin[i], v = r->direction[i], a = h->cell[i];
        if (v == 0) {
            if (x < a || x >= a+1) return false;
            continue;
        }
        double t0 = (a-x)/v, t1 = (a+1-x)/v;
        if (fmin(t0,t1) > lo) {
            lo = fmin(t0,t1);
            face = i;
        }
        hi = fmin(hi, fmax(t0,t1));
    }
    h->t = fmax(0, lo);
    h->normal[face] = r->direction[face] > 0 ? -1 : 1;
    return h->t < hi && h->t <= r->max_t;
}

static zr_result brute(const zr_ray *r, zr_hit *best)
{
    zr_result result = ZR_MISS;
    for (unsigned i = 0; i < N; ++i) {
        if (!cells[i]) continue;
        zr_hit h = {.cell = {i%X, i/X%Y, i/(X*Y)}};
        if (intersect(r, &h) && (result == ZR_MISS || h.t < best->t)) {
            *best = h;
            result = ZR_HIT;
        }
    }
    return result;
}

static uint64_t compare(zr_ray ray, uint64_t seed, bool faster)
{
    zr_hit ref = {0}, a, b;
    zr_result result = brute(&ray, &ref);
    assert(zr_cast(&grid, &ray, false, &a) == result);
    assert(zr_cast(&grid, &ray, true, &b) == result);
    assert(b.steps <= a.steps);
    if (faster) {
        assert(result == ZR_HIT);
        assert(b.steps < a.steps);
    }
    if (result == ZR_HIT) {
        assert(fabs(a.t - ref.t) < 1e-11 && a.t == b.t);
        for (int i = 0; i < 3; ++i) {
            assert(a.cell[i] == ref.cell[i] && b.cell[i] == ref.cell[i]);
            assert(a.normal[i] == ref.normal[i] && b.normal[i] == ref.normal[i]);
        }
    }
    assert(zr_digest(seed, result, a) == zr_digest(seed, result, b));
    return zr_digest(seed, result, a);
}

static uint64_t scene(void)
{
    cells[(11*Y+13)*X+17] = 1;
    cells[(22*Y+26)*X+34] = 1;
    cells[(2*Y+21)*X+7] = 1;
    assert(zr_build(&grid));
    uint64_t hash = UINT64_C(14695981039346656037);
    for (unsigned j = 0; j < 480; ++j) {
        zr_ray ray = {{17.5,13.5,11.5}, {0}, 100};
        int axis = j%3;
        double sign = (j/3)%2 ? -1 : 1;
        ray.direction[axis] = sign * (1 + (j%7)*0.125);
        if (j%4 != 0) {
            ray.direction[(axis+1)%3] = ((int)(j%17)-8)*0.0625;
            ray.direction[(axis+2)%3] = ((int)(j%13)-6)*0.0625;
        }
        double t = (j/6)%2 ? 8 : 32;
        for (int i = 0; i < 3; ++i) ray.origin[i] -= t*ray.direction[i];
        hash = compare(ray, hash, true);
    }
    hash = compare((zr_ray){{35,27,23},{-1,-1,-1},5}, hash, false);
    hash = compare((zr_ray){{17.2,13.4,11.2},{0,-2,0},2}, hash, false);
    hash = compare((zr_ray){{0,0,0},{1,1,1},50}, hash, false);
    hash = compare((zr_ray){{0,13,11},{1,0,0},17}, hash, true);
    hash = compare((zr_ray){{0,13,11},{1,0,0},16}, hash, false);
    return compare((zr_ray){{0,0,0},{-1,0,0},20}, hash, false);
}

static void distant(void)
{
    uint8_t voxels[16] = {[4] = 1}, map[4];
    zr_grid g = {{16,1,1}, voxels, 16, map, 4};
    zr_ray r = {{-1e16,0.5,0.5},{1,0,0},1e16+16};
    zr_hit a, b;
    assert(zr_build(&g));
    assert(zr_cast(&g, &r, false, &a) == ZR_HIT);
    assert(zr_cast(&g, &r, true, &b) == ZR_HIT);
    assert(a.t == 1e16+4 && b.t == a.t && a.cell[0] == 4 && b.cell[0] == 4);
    assert(a.normal[0] == -1 && b.normal[0] == -1);
    r = (zr_ray){{-1e30,0.5,0.5},{3,0,0},1e30};
    assert(zr_cast(&g, &r, false, &a) == ZR_HIT);
    assert(zr_cast(&g, &r, true, &b) == ZR_HIT);
    assert(a.t == 1e30/3 && b.t == a.t && a.cell[0] == 4 && b.cell[0] == 4);
}

static double sphere(const double p[3], const void *ctx)
{
    (void)ctx;
    return hypot(hypot(p[0],p[1]),p[2])-1;
}

static double box(const double p[3], const void *ctx)
{
    (void)ctx;
    double x = fabs(p[0])-1, y = fabs(p[1])-1, z = fabs(p[2])-1;
    return hypot(hypot(fmax(x,0),fmax(y,0)),fmax(z,0)) +
           fmin(0,fmax(x,fmax(y,z)));
}

static double torus(const double p[3], const void *ctx)
{
    (void)ctx;
    return hypot(hypot(p[0],p[1])-3,p[2])-1;
}

static void analytic(zr_field field, double x)
{
    zr_trace s = {field, NULL, 1e-13, 1e-5, 1, 128};
    zr_ray ray = {{x+0.06,-0.08,0}, {-0.6,0.8,0}, 1};
    zr_hit a, b;
    assert(zr_march(&s, &ray, &a) == ZR_HIT);
    s.omega = 1.2;
    assert(zr_march(&s, &ray, &b) == ZR_HIT);
    assert(b.steps < a.steps);
    assert(fabs(a.t-0.1) < 1e-9 && fabs(b.t-0.1) < 1e-9);
    for (int i = 0; i < 3; ++i) {
        assert(fabs(a.normal[i] - (i == 0)) < 1e-9);
        assert(fabs(b.normal[i] - (i == 0)) < 1e-9);
        assert(fabs(ray.origin[i]+b.t*ray.direction[i]-(i ? 0 : x)) < 1e-9);
    }
}

static double broken(const double p[3], const void *ctx)
{
    (void)p;
    (void)ctx;
    return NAN;
}

static void fields(void)
{
    analytic(sphere, 1);
    analytic(box, 1);
    analytic(torus, 4);
    zr_trace s = {sphere, NULL, 1e-12, 1e-5, 1.6, 8};
    zr_ray ray = {{-5,0,0},{2,0,0},10};
    zr_hit h;
    assert(zr_march(&s, &ray, &h) == ZR_HIT);
    assert(h.t == 2 && h.normal[0] == -1 && h.steps == 3);
    ray.max_t = 1;
    assert(zr_march(&s, &ray, &h) == ZR_MISS);
    ray.max_t = 10;
    s.budget = 1;
    assert(zr_march(&s, &ray, &h) == ZR_LIMIT);
    s.omega = 1.61;
    assert(zr_march(&s, &ray, &h) == ZR_INVALID);
    s.omega = 1;
    s.field = broken;
    assert(zr_march(&s, &ray, &h) == ZR_INVALID);
    s.field = NULL;
    assert(zr_march(&s, &ray, &h) == ZR_INVALID);
    assert(zr_march(NULL, &ray, &h) == ZR_INVALID);
}

static void boundaries(void)
{
    zr_ray r = {{0,0,0},{1,1,1},12};
    uint8_t v[8*8*8] = {[4*64+4*8+4] = 1, [3*64+4*8+4] = 1}, b[8];
    zr_grid g = {{8,8,8},v,sizeof v,b,sizeof b};
    zr_hit h;
    assert(zr_build(&g));
    for (int skip = 0; skip <= 1; ++skip) {
        assert(zr_cast(&g, &r, skip, &h) == ZR_HIT);
        assert(h.t == 4 && h.cell[2] == 4 && h.normal[0] == -1);
    }
    zr_trace s = {sphere,NULL,1e-12,1e-5,1.6,12};
    r = (zr_ray){{0,0,0},{0,0,2},2};
    assert(zr_march(&s, &r, &h) == ZR_HIT);
    assert(h.t == 0.5 && h.normal[2] == 1);
    r.direction[0] = DBL_MAX;
    r.direction[1] = DBL_MAX;
    assert(zr_march(&s, &r, &h) == ZR_INVALID);
}

static void guards(void)
{
    zr_grid g = grid;
    zr_ray r = {{-1,0,0},{1,0,0},4};
    zr_hit h = {.t = 42};
    assert(!zr_build(NULL));
    assert(zr_cast(NULL, &r, true, &h) == ZR_INVALID);
    assert(zr_cast(&g, NULL, true, &h) == ZR_INVALID);
    assert(zr_cast(&g, &r, true, NULL) == ZR_INVALID);
    g.capacity--;
    assert(!zr_build(&g));
    g = grid;
    g.brick_capacity--;
    assert(!zr_build(&g));
    g = grid;
    g.bricks = cells+1;
    assert(!zr_build(&g));
    g = grid;
    g.size[0] = g.size[1] = g.size[2] = UINT32_MAX;
    g.capacity = SIZE_MAX;
    assert(!zr_build(&g));
    union { zr_hit hit; zr_ray ray; } u = {.ray = r};
    assert(zr_cast(&grid, &u.ray, true, &u.hit) == ZR_INVALID);
    r.direction[0] = 0;
    assert(zr_cast(&grid, &r, true, &h) == ZR_INVALID);
    r.direction[0] = NAN;
    assert(zr_cast(&grid, &r, true, &h) == ZR_INVALID);
    r.direction[0] = 1;
    r.max_t = 0;
    assert(zr_cast(&grid, &r, true, &h) == ZR_INVALID);
    r.max_t = -1;
    assert(zr_cast(&grid, &r, true, &h) == ZR_INVALID);
    assert(h.t == 42);
    r.max_t = 10;
    r.origin[1] = Y;
    assert(zr_cast(&grid, &r, true, &h) == ZR_MISS);
}

int main(void)
{
    uint64_t digest = scene();
    assert(scene() == digest);
    assert(digest == UINT64_C(0xf5d3567745a46f97));
    fields();
    guards();
    distant();
    boundaries();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
