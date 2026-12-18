/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmetaball/zmetaball.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

typedef zm_vec V;
enum { N = 24, S = 25*25*25, M = 20000, H = 5*M };
static zm_node nodes[S];
static zm_vertex vertices[M];
static zm_triangle faces[2*M];
static zm_edge edges[H];
static zm_mesh mesh = {vertices,faces,M,2*M,0,0};
static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint64_t x)
{
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)x)*UINT64_C(1099511628211);
        x >>= 8;
    }
}

static double length(V p) { return hypot(hypot(p.x,p.y),p.z); }
static V diff(V a, V b) { return (V){a.x-b.x,a.y-b.y,a.z-b.z}; }

static zm_sample sphere(V p, const void *data)
{
    (void)data;
    double r = length(p), d = r > 0 ? r : 1;
    return (zm_sample){r-1,{p.x/d,p.y/d,p.z/d}};
}

static zm_grid grid(zm_field f, const void *data)
{
    return (zm_grid){{-1.5,-1.5,-1.5},0.125,N,f,data,nodes,S};
}

static size_t parent[M];

static size_t root(size_t i)
{
    while (parent[i] != i) {
        parent[i] = parent[parent[i]];
        i = parent[i];
    }
    return i;
}

static void check_connected(void)
{
    for (size_t i = 0; i < mesh.nv; ++i) parent[i] = i;
    for (size_t i = 0; i < mesh.nf; ++i) {
        zm_triangle t = faces[i];
        parent[root(t.b)] = root(t.a);
        parent[root(t.c)] = root(t.a);
    }
    for (size_t i = 1; i < mesh.nv; ++i) assert(root(i) == root(0));
}

static double check_closed(void)
{
    zm_stats s;
    assert(zm_measure(&mesh,edges,H,&s));
    check_connected();
    assert(s.volume > 0 && s.euler == 2);
    assert(2*s.edges == 3*mesh.nf && mesh.nv+mesh.nf == s.edges+2);
    for (size_t i = 0; i < H; ++i) assert(!edges[i].state || edges[i].state == 3);
    mix(mesh.nv);
    mix(mesh.nf);
    mix((uint64_t)llround(s.volume*1e7));
    for (size_t i = 0; i < mesh.nf; ++i) {
        mix(faces[i].a);
        mix(faces[i].b);
        mix(faces[i].c);
    }
    return s.volume;
}

static void test_sphere(void)
{
    assert(zm_march(grid(sphere,NULL),&mesh));
    double exact = 4*acos(-1.0)/3;
    assert(fabs(check_closed()/exact-1) < 0.03);
    for (size_t i = 0; i < mesh.nv; ++i) {
        zm_vertex v = vertices[i];
        assert(length(diff(v.n,sphere(v.p,NULL).gradient)) < 1e-3);
    }
    zm_stats s;
    zm_triangle t = faces[0];
    faces[0] = (zm_triangle){t.b,t.a,t.c};
    assert(!zm_measure(&mesh,edges,H,&s));
    faces[0] = t;
    --mesh.nf;
    assert(!zm_measure(&mesh,edges,H,&s));
    faces[mesh.nf++] = faces[0];
    assert(!zm_measure(&mesh,edges,H,&s));
    assert(zm_dual(grid(sphere,NULL),&mesh));
    assert(fabs(check_closed()/exact-1) < 0.03);
}

static zm_sample box(V p, const void *data)
{
    (void)data;
    zm_sample x = {fabs(p.x)-0.71,{copysign(1,p.x),0,0}};
    zm_sample y = {fabs(p.y)-0.71,{0,copysign(1,p.y),0}};
    zm_sample z = {fabs(p.z)-0.71,{0,0,copysign(1,p.z)}};
    return zm_csg(zm_csg(x,y,ZM_INTERSECTION),z,ZM_INTERSECTION);
}

static void test_box(void)
{
    assert(zm_dual(grid(box,NULL),&mesh));
    assert(fabs(check_closed()-1.42*1.42*1.42) < 1e-10);
    size_t corners = 0;
    for (size_t i = 0; i < mesh.nv; ++i) {
        V p = vertices[i].p;
        V delta = {fabs(p.x)-0.71,fabs(p.y)-0.71,fabs(p.z)-0.71};
        if (length(delta) < 1e-10) ++corners;
    }
    assert(corners == 8);
}

static void test_qef(void)
{
    V lo = {0}, hi = {1,1,1}, x;
    zm_vertex planes[] = {{{0.2,0,0},{1,0,0}},{{0,0.4,0},{0,1,0}},{{0,0,0.6},{0,0,1}}};
    assert(zm_qef(planes,3,lo,hi,&x));
    assert(length(diff(x,(V){0.2,0.4,0.6})) < 1e-10);
    zm_vertex flat[] = {{{0.1,0.9,0.4},{1,1,0}},{{0.9,0.1,0.8},{1,1,0}}};
    assert(zm_qef(flat,2,lo,hi,&x));
    assert(length(diff(x,(V){0.5,0.5,0.6})) < 1e-12);
    zm_vertex cylinder[] = {{{0.5,0,0.2},{1,0,0}},{{0.3,0.4,0.8},{3,4,0}}};
    assert(zm_qef(cylinder,2,lo,hi,&x));
    assert(length(diff(x,(V){0.5,0.25,0.5})) < 1e-12);
    zm_vertex skew[] = {{{1,1,0},{1,1,0}},{{0,0,0},{0,1,0}}};
    assert(zm_qef(skew,2,lo,hi,&x));
    assert(length(diff(x,(V){1,1.0/3,0})) < 1e-10);
    assert(!zm_qef(planes,3,lo,hi,&planes[0].p));
    assert(!zm_qef(planes,SIZE_MAX,lo,hi,&x));
    planes[1].n.y = NAN;
    assert(!zm_qef(planes,3,lo,hi,&x));
}

static void test_neck(void)
{
    zm_ball b[] = {{{-0.48,0,0},1,1},{{0.48,0,0},1,1}};
    zm_cloud c = {b,2,0.5};
    zm_sample s = zm_metaballs((V){0},&c);
    assert(s.value < 0 && length(s.gradient) == 0);
    V p = {0,0.2,0};
    zm_sample t = zm_metaballs(p,&c);
    assert(fabs(t.gradient.y-2.4*pow(1-0.48*0.48-0.04,2)) < 1e-12);
    assert(zm_csg(s,t,ZM_UNION).value == s.value);
    assert(zm_csg(s,t,ZM_DIFFERENCE).gradient.y == -t.gradient.y);
    assert(zm_march(grid(zm_metaballs,&c),&mesh));
    check_closed();
    assert(zm_dual(grid(zm_metaballs,&c),&mesh));
    check_closed();
    b[0].radius = 0;
    assert(!zm_march(grid(zm_metaballs,&c),&mesh));
    c.count = SIZE_MAX;
    assert(isnan(zm_metaballs(p,&c).value));
}

static void test_guards(void)
{
    zm_grid g = grid(sphere,NULL);
    zm_mesh m = mesh;
    assert(!zm_march(g,NULL));
    assert(!zm_dual(grid(zm_metaballs,nodes),&m));
    assert(!zm_march(grid(NULL,NULL),&m));
    assert(!zm_measure(NULL,edges,H,NULL));
    assert(!zm_qef(NULL,1,(V){0},(V){0},NULL));
    m.faces = (void *)vertices;
    assert(!zm_march(g,&m));
    m = mesh;
    m.vertex_capacity = 1;
    assert(!zm_march(g,&m) && !m.nv && !m.nf);
    m = mesh;
    m.face_capacity = 1;
    assert(!zm_dual(g,&m) && !m.nf);
    g.capacity = S-1;
    assert(!zm_march(g,&mesh));
    g.capacity = S;
    g.step = NAN;
    assert(!zm_dual(g,&mesh));
    g.step = DBL_MAX;
    assert(!zm_march(g,&mesh));
    g.cells = SIZE_MAX-1;
    assert(!zm_march(g,&mesh));
}

int main(void)
{
    test_sphere();
    test_box();
    test_qef();
    test_neck();
    test_guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
