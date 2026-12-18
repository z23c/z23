// SPDX-License-Identifier: Apache-2.0
// Purpose: Qualify mesh reduction, hierarchy bounds and rejection paths.
#include "zsimplify/zsimplify.h"
#include "../src/zsmp_internal.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    zsim_point p[81];
    zsim_face f[128];
    zsim_work w[81];
    uint8_t mask[81];
} grid;

static zsim_mesh make_grid(grid *g, bool curved)
{
    size_t n = 0;
    for (unsigned i = 0; i < 81; ++i) {
        unsigned x = i%9, y = i/9;
        double u = ((int)x-4)*0.12, v = ((int)y-4)*0.12;
        g->p[i] = curved ?
            (zsim_point){{cos(v)*sin(u),sin(v),cos(v)*cos(u)}} :
            (zsim_point){{x,y,0}};
        if (x == 8 || y == 8) continue;
        g->f[n++] = (zsim_face){{i,i+1,i+10}};
        g->f[n++] = (zsim_face){{i,i+10,i+9}};
    }
    return (zsim_mesh){g->p,81,g->f,n,g->mask,g->w,81};
}

static bool edge(zsim_mesh m, unsigned a, unsigned b)
{
    for (size_t t = 0; t < m.triangles; ++t) {
        const uint32_t *v = m.faces[t].v;
        for (int i = 0; i < 3; ++i)
            if (v[i] == a && v[(i+1)%3] == b) return true;
    }
    return false;
}

static void borders(zsim_mesh m, const zsim_point *orig)
{
    for (unsigned i = 0; i < 81; ++i) {
        if (i%9 && i%9 != 8 && i >= 9 && i < 72) continue;
        assert(memcmp(&orig[i],&m.points[i],sizeof orig[i]) == 0);
        assert(m.work[i].locked);
    }
    for (unsigned i = 0; i < 8; ++i) {
        assert(edge(m,i,i+1));
        assert(edge(m,i+73,i+72));
        assert(edge(m,i*9+9,i*9));
        assert(edge(m,i*9+8,i*9+17));
    }
}

// Twice projected area or six times signed volume relative to the origin.
static double measure(zsim_mesh m, bool curved)
{
    double sum = 0;
    for (size_t i = 0; i < m.triangles; ++i) {
        const uint32_t *v = m.faces[i].v;
        const float *a = m.points[v[0]].xyz, *b = m.points[v[1]].xyz;
        const float *c = m.points[v[2]].xyz;
        double det = 0;
        for (int j = 0; j < 3; ++j) {
            int k = (j+1)%3, l = (j+2)%3;
            double cross = ((double)b[k]-a[k])*(c[l]-a[l])
                         - ((double)b[l]-a[l])*(c[k]-a[k]);
            det += cross*(curved ? a[j] : j == 2);
        }
        assert(det > 0);
        sum += det;
    }
    return sum;
}

static uint64_t planar(void)
{
    grid g = {0};
    zsim_mesh m = make_grid(&g,false);
    zsim_point orig[81];
    memcpy(orig,g.p,sizeof orig);
    zsim_result r;
    assert(zsim_simplify(&m,29,8,&r));
    printf("grid triangles=%zu qem=%g digest=%016" PRIx64 "\n",
           m.triangles,r.peak_qem,zsim_digest(&m));
    assert(!r.reached && m.triangles == 30 && r.collapses == 49);
    assert(r.distance_bound == 0 && r.peak_qem == 0 && measure(m,false) == 128);
    borders(m,orig);
    return zsim_digest(&m);
}

static void patch(void)
{
    grid g = {0};
    zsim_mesh m = make_grid(&g,true);
    g.mask[40] = 1;
    zsim_point orig[81];
    memcpy(orig,g.p,sizeof orig);
    double volume = measure(m,true);
    zsim_result r;
    assert(zsim_simplify(&m,64,4,&r));
    double change = fabs(measure(m,true)/volume-1);
    printf("patch triangles=%zu qem=%g volume_delta=%g\n",m.triangles,r.peak_qem,change);
    assert(r.reached && m.triangles == 64 && change < 0.02);
    assert(r.peak_qem > 0 && r.peak_qem < 0.01);
    assert(memcmp(&orig[40],&g.p[40],sizeof orig[40]) == 0);
    borders(m,orig);
    bool active = false;
    for (size_t i = 0; i < m.triangles; ++i) {
        for (int j = 0; j < 3; ++j) {
            uint32_t id = g.f[i].v[j];
            active |= id == 40;
            float *p = g.p[id].xyz;
            assert(fabs(hypot(hypot(p[0],p[1]),p[2])-1) <= sqrt(r.peak_qem));
        }
    }
    assert(active);
}

static void contains(zsim_cluster a, zsim_cluster b, double delta)
{
    double x = a.center[0]-b.center[0], y = a.center[1]-b.center[1];
    assert(a.radius > hypot(hypot(x,y),a.center[2]-b.center[2])+b.radius);
    assert(a.error >= b.error + delta);
}

// Nodes 0..2 are leaves, 3 and 4 share leaf 1, and 5 is the root.
// Project all errors at a common depth. The frontier is a set so a shared
// leaf is emitted once. Check that every leaf has exactly one selected level.
static unsigned cut(zsim_cluster root, const zsim_cluster *branches,
                    const zsim_cluster *leaves, double pixels)
{
    zsim_cluster nodes[] = {leaves[0],leaves[1],leaves[2],branches[0],branches[1],root};
    const unsigned children[] = {0,0,0,3,6,24};
    unsigned frontier = 1u << 5;
    for (int i = 5; i >= 0; --i) {
        if (!(frontier & (1u << i))) continue;
        if (nodes[i].error*pixels > 1) {
            assert(children[i]);
            frontier = (frontier & ~(1u << i)) | children[i];
        }
    }
    return frontier;
}

static void hierarchy(void)
{
    zsim_cluster leaves[3], branches[2], root;
    for (int i = 0; i < 3; ++i) {
        zsim_point p[] = {{{i,0,0}},{{i,2,0}},{{i,1,1}}};
        assert(zsim_leaf(p,3,&leaves[i]));
        assert(leaves[i].radius >= 1 && leaves[i].radius < 1.000001);
    }
    for (int i = 0; i < 2; ++i) {
        assert(zsim_parent(leaves+i,2,0.25,0,&branches[i]));
        contains(branches[i],leaves[i],0.5);
        contains(branches[i],leaves[i+1],0.5);
    }
    assert(zsim_parent(branches,2,1,2,&root));
    for (int i = 0; i < 2; ++i) contains(root,branches[i],2);
    assert(cut(root,branches,leaves,0.1) == 32);
    assert(cut(root,branches,leaves,1) == 24);
    assert(cut(root,branches,leaves,10) == 7);
    assert(!zsim_parent(branches,2,1,2,branches));
    assert(!zsim_parent(branches,2,NAN,0,&root));
    branches[1].radius = INFINITY;
    assert(!zsim_parent(branches,2,0,0,&root));
}

static void invalid(void)
{
    grid g = {0};
    zsim_mesh m = make_grid(&g,false);
    zsim_result r;
    m.capacity = 0;
    assert(!zsim_simplify(&m,10,1,&r));
    m.capacity = 81;
    m.locked_vertex_mask = (void *)&g.p[1];
    assert(!zsim_simplify(&m,10,1,&r));
    m.locked_vertex_mask = NULL;
    g.p[2].xyz[2] = NAN;
    assert(!zsim_simplify(&m,10,1,&r));
    g.p[2].xyz[2] = INFINITY;
    assert(!zsim_simplify(&m,10,1,&r));
    g.p[2].xyz[2] = 0;
    g.f[127].v[2] = 81;
    assert(!zsim_simplify(&m,10,1,&r));
    g.f[127].v[2] = g.f[127].v[1];
    assert(!zsim_simplify(&m,10,1,&r));
}

static void solver(void)
{
    zsim_point a = {{0,0,0}}, b = {{2,2,2}};
    zsim_quadric q = {{1,0,0,-1,1,0,-2,1,-3,14}};
    zsim_point p = zs_best(q,a,b);
    assert(p.xyz[0] == 1 && p.xyz[1] == 2 && p.xyz[2] == 3);
    assert(zs_cost(q,p) == 0);
    q = (zsim_quadric){{1,0,0,-1,0,0,0,0,0,1}};
    p = zs_best(q,a,b);
    assert(p.xyz[0] == 1 && zs_cost(q,p) == 0);
    q.q[3] = -2;
    q.q[9] = 4;
    assert(zs_best(q,a,b).xyz[0] == 2);
}

static void foldover(void)
{
    // The first spoke would send the center across the concave notch.
    zsim_point p[] = {{{3,3,0}},{{1,2,0}},{{0,3,0}},{{0,0,0}},
                      {{3,0,0}},{{1,1,0}}};
    zsim_face f[] = {{{5,0,1}},{{1,2,5}},{{2,3,5}},{{3,4,5}},{{4,0,5}}};
    zsim_work w[6];
    zsim_mesh m = {p,6,f,5,NULL,w,6};
    double area = measure(m,false);
    zsim_result r;
    assert(zsim_simplify(&m,3,0,&r) && r.reached);
    assert(measure(m,false) == area);
    assert(!edge(m,0,2) && !edge(m,2,0));
}

int main(void)
{
    uint64_t h = planar();
    assert(h == UINT64_C(0xfb5f4485a3bed87b) && h == planar());
    patch();
    hierarchy();
    invalid();
    solver();
    foldover();
    return 0;
}
