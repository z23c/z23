/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zbvhbuild/zbvhbuild.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { N = 128, RAYS = 512 };
static zb_tri mesh[N];
static zb_node nodes[2*N-1];
static uint32_t ids[N];
static zb_tree tree;

static void build(size_t n)
{
    assert(zb_build(&tree, mesh, n, nodes, 2*n-1, ids, n));
    assert(tree.used <= 2*n-1 && tree.cost > 0);
}

static void face(int axis, int side, int *k)
{
    const int steps[] = {4,4,2};
    int u = (axis+1)%3, v = (axis+2)%3;
    double du = 2.0/steps[u], dv = 2.0/steps[v];
    for (int i = 0; i < steps[u]; ++i) {
        for (int j = 0; j < steps[v]; ++j) {
            zb_vec a;
            a.x[axis] = side;
            a.x[u] = -1 + i*du;
            a.x[v] = -1 + j*dv;
            zb_vec b = a, c = a, d = a;
            b.x[u] += du;
            c.x[u] += du;
            c.x[v] += dv;
            d.x[v] += dv;
            mesh[(*k)++] = (zb_tri){a,b,c};
            mesh[(*k)++] = (zb_tri){a,c,d};
        }
    }
}

static double random_coord(void)
{
    static uint32_t state = 73;
    state = 1664525u*state + 1013904223u;
    return (double)(state >> 16)/32768 - 1;
}

static zb_ray sample(int i)
{
    zb_ray r = {.t_max = 10};
    if (i < N) {
        zb_tri tri = mesh[i];
        for (int j = 0; j < 3; ++j) {
            double x = (tri.a.x[j] + tri.c.x[j])/2;
            r.origin.x[j] = 3*x;
            r.dir.x[j] = -2*x;
        }
    } else {
        for (int j = 0; j < 3; ++j) {
            r.origin.x[j] = 3*random_coord();
            r.dir.x[j] = 2*random_coord() - r.origin.x[j];
        }
        if (i%5 == 0) r.t_max = 0.5;
    }
    return r;
}

static zb_hit brute(zb_ray r)
{
    zb_hit best = {0};
    for (int i = 0; i < N; ++i) {
        zb_hit h = zb_triangle(&mesh[i],r);
        if (h.hit && (!best.hit || h.t < best.t)) {
            best = h;
            best.prim_id = i;
        }
    }
    return best;
}

static void compare(zb_ray r, bool required)
{
    zb_hit h = zb_closest(&tree,r), b = brute(r);
    assert(h.tested < N);
    assert(h.hit == b.hit);
    assert(zb_any(&tree,r) == h.hit);
    assert(!required || h.hit);
    if (!h.hit) return;
    assert(h.prim_id == b.prim_id);
    assert(fabs(h.t-b.t) < 1e-11);
    assert(fabs(h.u-b.u) < 1e-11);
    assert(fabs(h.v-b.v) < 1e-11);
    r.t_max = h.t;
    assert(!zb_any(&tree,r));
}

static uint64_t cube(void)
{
    int k = 0;
    for (int a = 0; a < 3; ++a) {
        face(a,-1,&k);
        face(a,1,&k);
    }
    assert(k == N);
    build(N);
    assert(tree.used > 1 && tree.cost < N);
    zb_ray rays[RAYS];
    for (int i = 0; i < RAYS; ++i) {
        rays[i] = sample(i);
        compare(rays[i], i < N);
    }
    zb_nearest q = zb_point(&tree,(zb_vec){{2,0.25,-0.5}});
    assert(q.found && q.distance2 == 1 && q.point.x[0] == 1);
    uint64_t h = zb_digest(&tree,rays,RAYS);
    build(N);
    assert(h && h == zb_digest(&tree,rays,RAYS));
    assert(h != zb_digest(&tree,rays,RAYS-1));
    return h;
}

static void square(void)
{
    mesh[0] = (zb_tri){{{0,0,0}}, {{1,0,0}}, {{1,1,0}}};
    mesh[1] = (zb_tri){{{0,0,0}}, {{1,1,0}}, {{0,1,0}}};
    build(2);
    for (int i = 0; i <= 64; ++i) {
        double x = i/64.0;
        zb_ray r = {{{x-0.25,x+0.5,2}}, {{0.25,-0.5,-2}}, 0, 3};
        zb_hit h = zb_closest(&tree,r);
        assert(h.hit && h.t == 1 && h.prim_id == 0);
        assert(h.u == 0 && h.v == x && h.normal.x[2] == 1);
        assert(zb_triangle(mesh+1,r).hit && zb_any(&tree,r));
        r.t_max = 1;
        assert(!zb_any(&tree,r));
    }
    zb_nearest q = zb_point(&tree,(zb_vec){{0.25,0.75,3}});
    assert(q.found && q.prim_id == 1 && q.distance2 == 9);
    assert(q.point.x[0] == 0.25 && q.point.x[1] == 0.75);
    for (int i = 1; i < N; ++i) mesh[i] = mesh[0];
    build(N);
    assert(tree.used == 63 && tree.cost == N+31);
    zb_ray r = {{{0.5,0.25,1}}, {{0,0,-1}}, 0, 2};
    assert(zb_closest(&tree,r).hit && zb_any(&tree,r));
}

static void tiny(void)
{
    mesh[0] = (zb_tri){{{0,0,1e-100}}, {{1e-150,0,1e-100}}, {{0,1e-150,1e-100}}};
    build(1);
    zb_ray r = {{{2.5e-151,2.5e-151,0}}, {{0,0,1}}, 5e-101, 2e-100};
    zb_hit h = zb_closest(&tree,r);
    assert(h.hit && fabs(h.t/1e-100-1) < 1e-14);
    mesh[0].b.x[2] = 2e-100;
    build(1);
    h = zb_closest(&tree,r);
    assert(h.hit && fabs(h.t/1e-100-1.25) < 1e-14);
    mesh[0] = (zb_tri){{{0,0,0}}, {{1e-90,0,0}}, {{0,1e-90,0}}};
    build(1);
    zb_nearest q = zb_point(&tree,(zb_vec){{2.5e-91,2.5e-91,0}});
    assert(q.found && q.distance2 == 0);
}

static void cost_and_order(void)
{
    mesh[0] = (zb_tri){{{0,0,0}}, {{1,0,0}}, {{0,1,0}}};
    mesh[1] = (zb_tri){{{0,0,2}}, {{1,0,2}}, {{0,1,2}}};
    build(2);
    assert(tree.used == 3 && fabs(tree.cost-1.4) < 1e-14);
    zb_ray r = {{{0.25,0.25,3}}, {{0,0,-1}}, 0, 5};
    zb_hit h = zb_closest(&tree,r);
    assert(h.hit && h.prim_id == 1 && h.t == 1 && h.tested == 1);
    r.t_min = 2;
    h = zb_closest(&tree,r);
    assert(h.hit && h.prim_id == 0 && h.t == 3 && h.tested == 1);
}

static void guards(void)
{
    zb_ray r = {{{0,0,1}}, {{0,0,-1}}, 0, 2};
    assert(zb_build(&tree,NULL,0,NULL,0,NULL,0));
    assert(!zb_any(&tree,r) && !zb_point(&tree,r.origin).found);
    assert(!zb_build(NULL,mesh,2,nodes,3,ids,2));
    assert(!zb_build(&tree,NULL,2,nodes,3,ids,2));
    assert(!zb_build(&tree,mesh,2,NULL,3,ids,2));
    assert(!zb_build(&tree,mesh,2,nodes,3,NULL,2));
    assert(!zb_build(&tree,mesh,2,nodes,2,ids,2));
    assert(!zb_build(&tree,mesh,2,nodes,3,ids,1));
    assert(!zb_build(&tree,mesh,SIZE_MAX,nodes,SIZE_MAX,ids,SIZE_MAX));
    assert(!zb_build(&tree,mesh,2,nodes,3,(uint32_t *)(nodes+1),2));
    assert(!zb_build(&tree,mesh,2,(zb_node *)mesh,3,ids,2));
    assert(!zb_closest(NULL,r).hit && !zb_triangle(NULL,r).hit);
    assert(!zb_digest(&tree,&r,SIZE_MAX) && !zb_digest(&tree,NULL,1));
    mesh[0].a.x[0] = NAN;
    assert(!zb_build(&tree,mesh,1,nodes,1,ids,1));
    mesh[0].a.x[0] = DBL_MAX;
    assert(!zb_build(&tree,mesh,1,nodes,1,ids,1));
    mesh[0] = (zb_tri){{{0,0,0}}, {{1,0,0}}, {{2,0,0}}};
    build(1);
    assert(!zb_any(&tree,r));
    zb_nearest q = zb_point(&tree,(zb_vec){{1.5,2,0}});
    assert(q.found && q.distance2 == 4 && q.point.x[0] == 1.5);
    mesh[0] = mesh[1];
    build(1);
    r.origin.x[2] = 3;
    assert(zb_any(&tree,r));
    r.dir = (zb_vec){0};
    assert(!zb_closest(&tree,r).hit && !zb_any(&tree,r));
    r.dir.x[2] = NAN;
    assert(!zb_any(&tree,r) && !zb_point(&tree,r.dir).found);
    r.dir.x[2] = -1;
    r.t_max = NAN;
    assert(!zb_any(&tree,r));
}

int main(void)
{
    uint64_t h = cube();
    square();
    tiny();
    cost_and_order();
    guards();
    printf("%016" PRIx64 "\n",h);
    return 0;
}
