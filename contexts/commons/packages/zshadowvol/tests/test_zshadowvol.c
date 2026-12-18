/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zshadowvol/zshadowvol.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zv_vec box[] = {
    {-1,-1,-1},{1,-1,-1},{1,1,-1},{-1,1,-1},
    {-1,-1,1},{1,-1,1},{1,1,1},{-1,1,1}
};
static const zv_tri sides[] = {
    {{0,2,1}},{{0,3,2}},{{4,5,6}},{{4,6,7}},
    {{0,1,5}},{{0,5,4}},{{1,2,6}},{{1,6,5}},
    {{2,3,7}},{{2,7,6}},{{3,0,4}},{{3,4,7}}
};
static const zv_vec diamond[] = {
    {1,0,0},{0,1,0},{-1,0,0},{0,-1,0},{0,0,1},{0,0,-1}
};
static const zv_tri facets[] = {
    {{0,1,4}},{{1,2,4}},{{2,3,4}},{{3,0,4}},
    {{1,0,5}},{{2,1,5}},{{3,2,5}},{{0,3,5}}
};
static const zv_mesh cube = {box,8,sides,12}, oct = {diamond,6,facets,8};
static const zv_light sun = {ZV_SUN,{0,0,1},40}, lamp = {ZV_POINT,{0,0,5},40};
static zv_vec vertices[32];
static zv_tri faces[60];
static zv_edge edges[18];
static zv_face adj[12];
static const zv_volume storage = {
    .vertices=vertices,.vertex_capacity=32,.faces=faces,.face_capacity=60,
    .edges=edges,.edge_capacity=18,.adj=adj,.adj_capacity=12
};

static void check_pair(zv_volume v, size_t a, size_t b)
{
    size_t fwd = 0, rev = 0;
    assert(a < v.nv && b < v.nv && a != b);
    for (size_t i = 0; i < v.nf; ++i)
        for (int k = 0; k < 3; ++k) {
            size_t x = faces[i].v[k], y = faces[i].v[(k+1)%3];
            fwd += x == a && y == b;
            rev += x == b && y == a;
        }
    assert(fwd == 1 && rev == 1);
}

static void topology(zv_volume v, zv_mesh m)
{
    size_t in[8] = {0}, out[8] = {0}, lit = 0;
    for (size_t i = 0; i < v.ne; ++i) {
        assert(edges[i].a < m.nv && edges[i].b < m.nv);
        assert(++out[edges[i].a] == 1);
        assert(++in[edges[i].b] == 1);
    }
    for (size_t i = 0; i < m.nv; ++i) assert(in[i] == out[i]);
    size_t at = edges[0].a;
    for (size_t i = 0; i < v.ne; ++i) {
        size_t j = 0;
        while (j < v.ne && edges[j].a != at) ++j;
        assert(j < v.ne);
        at = edges[j].b;
        assert((at == edges[0].a) == (i+1 == v.ne));
    }
    for (size_t i = 0; i < m.nf; ++i) lit += adj[i].lit;
    assert(v.nf == 2*(lit+v.ne));
    for (size_t i = 0; i < v.nf; ++i)
        for (int k = 0; k < 3; ++k)
            check_pair(v,faces[i].v[k],faces[i].v[(k+1)%3]);
}

static zv_vec sub(zv_vec a, zv_vec b)
{
    return (zv_vec){a.x-b.x,a.y-b.y,a.z-b.z};
}

static zv_vec cross(zv_vec a, zv_vec b)
{
    return (zv_vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}

static double dot(zv_vec a, zv_vec b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

/* Independent barycentric intersection against the original occluder. */
static bool blocked(zv_mesh m, zv_light l, zv_vec p)
{
    zv_vec d = l.kind == ZV_POINT ? sub(l.light,p) : l.light;
    for (size_t i = 0; i < m.nf; ++i) {
        const size_t *t = m.faces[i].v;
        zv_vec a = m.vertices[t[0]], e = sub(m.vertices[t[1]],a);
        zv_vec f = sub(m.vertices[t[2]],a), s = sub(p,a);
        zv_vec h = cross(d,f), q = cross(s,e);
        double det = dot(e,h);
        if (!det) continue;
        double u = dot(s,h)/det, v = dot(d,q)/det, r = dot(f,q)/det;
        if (u < 0 || v < 0 || u+v > 1) continue;
        if (r > 0 && (l.kind == ZV_SUN || r < 1)) return true;
    }
    return false;
}

static void receivers(zv_mesh m, zv_light l, zv_volume v)
{
    const zv_vec eyes[] = {{0,0,-2},{4,3,7}};
    const double depth[] = {-9,-4,-1.25,2,7};
    int dark = 0;
    for (int i = -3; i <= 3; ++i)
        for (int j = -3; j <= 3; ++j)
            for (int k = 0; k < 5; ++k) {
                zv_vec p = {i*0.71875,j*0.59375,depth[k]};
                bool expected = blocked(m,l,p);
                dark += expected;
                for (int n = 0; n < 2; ++n) {
                    zv_counts q;
                    assert(zv_query(&v,eyes[n],p,&q));
                    assert(q.fail == expected && q.pass == expected);
                }
            }
    assert(dark > 0 && dark <= 147);
}

static uint64_t exercise(zv_mesh m, zv_light l)
{
    zv_volume v = storage;
    assert(zv_build(m,l,&v));
    assert(v.ne == 4);
    topology(v,m);
    receivers(m,l,v);
    uint64_t a = v.silhouette_digest, b = v.volume_digest;
    assert(zv_build(m,l,&v));
    assert(a == v.silhouette_digest && b == v.volume_digest);
    l.distance *= 2;
    assert(zv_build(m,l,&v));
    assert(a == v.silhouette_digest && b != v.volume_digest);
    return a ^ b;
}

static void invalid_mesh(void)
{
    zv_volume v = storage;
    zv_mesh m = cube;
    --m.nf;
    assert(!zv_build(m,sun,&v));
    zv_tri bad[12];
    for (int i = 0; i < 12; ++i) bad[i] = sides[i];
    m = (zv_mesh){box,8,bad,12};
    bad[0] = bad[1];
    assert(!zv_build(m,sun,&v));
    bad[0].v[1] = SIZE_MAX;
    assert(!zv_build(m,sun,&v));
    zv_vec xyz[8];
    for (int i = 0; i < 8; ++i) xyz[i] = box[i];
    xyz[3].x = NAN;
    assert(!zv_build((zv_mesh){xyz,8,sides,12},sun,&v));
    assert(!zv_build(cube,(zv_light){ZV_SUN,{0,0,0},1},&v));
    assert(!zv_build(cube,(zv_light){ZV_POINT,box[0],1},&v));
    assert(!zv_build(cube,(zv_light){ZV_SUN,{0,0,1},INFINITY},&v));
    assert(!zv_build(cube,(zv_light){ZV_SUN,{0,0,NAN},1},&v));
}

static void guards(void)
{
    zv_volume v = storage;
    assert(!zv_build(cube,sun,NULL));
    v.faces = NULL;
    assert(!zv_build(cube,sun,&v));
    v = storage;
    v.edges = (zv_edge *)(vertices+1);
    assert(!zv_build(cube,sun,&v));
    v = storage;
    v.face_capacity = SIZE_MAX;
    assert(!zv_build(cube,sun,&v));
    v = storage;
    v.vertex_capacity = 15;
    assert(!zv_build(cube,sun,&v));
    v = storage;
    v.face_capacity = 11;
    assert(!zv_build(cube,sun,&v));
    v = storage;
    v.edge_capacity = 3;
    assert(!zv_build(cube,sun,&v));
    v = storage;
    v.adj_capacity = 11;
    assert(!zv_build(cube,sun,&v));
}

static void queries(void)
{
    zv_volume v = storage;
    zv_vec eye = {0,0,-2}, p = {0,0,-5};
    zv_counts q;
    assert(zv_build(cube,sun,&v));
    assert(!zv_query(NULL,eye,p,&q));
    assert(!zv_query(&v,eye,p,NULL));
    assert(!zv_query(&v,eye,p,(zv_counts *)vertices));
    assert(!zv_query(&v,eye,(zv_vec){NAN,0,0},&q));
    assert(zv_query(&v,eye,p,&q) && q.fail == 1 && q.pass == 1);
    assert(zv_query(&v,p,p,&q) && q.fail == 1 && q.pass == 1);
    assert(zv_query(&v,eye,(zv_vec){0,0,-41},&q) && !q.fail);
    assert(zv_query(&v,eye,(zv_vec){1,0,-3},&q) && !q.fail);
    assert(zv_query(&v,eye,(zv_vec){-1,0,-3},&q) && q.fail == 1);
    faces[0].v[1] = SIZE_MAX;
    assert(!zv_query(&v,eye,p,&q));
}

static void saddle(void)
{
    const zv_vec ring[] = {{1,0,1},{1,1,0},{-1,1,0},{-1,0,-1},
                           {-1,-1,0},{1,-1,0},{0,0,0},{0,0,-4}};
    zv_tri shell[12];
    for (size_t i = 0; i < 6; ++i) {
        shell[i] = (zv_tri){{i,(i+1)%6,6}};
        shell[i+6] = (zv_tri){{(i+1)%6,i,7}};
    }
    zv_volume v = storage;
    zv_light oblique = {ZV_SUN,{1,0,0.5},20};
    assert(zv_build((zv_mesh){ring,8,shell,12},oblique,&v));
    assert(v.nv > 16);
    zv_counts q;
    zv_vec eye = {3,2,5}, p = {-3,0.25,-2.5};
    assert(blocked((zv_mesh){ring,8,shell,12},oblique,p));
    assert(zv_query(&v,eye,p,&q) && q.fail > 0 && q.pass == q.fail);
    for (size_t i = 0; i < v.nf; ++i)
        for (int k = 0; k < 3; ++k)
            check_pair(v,faces[i].v[k],faces[i].v[(k+1)%3]);
}

int main(void)
{
    invalid_mesh();
    saddle();
    guards();
    queries();
    zv_volume v = storage;
    assert(zv_build(oct,(zv_light){ZV_SUN,{1,1,0},40},&v));
    topology(v,oct);
    assert(zv_build(cube,(zv_light){ZV_POINT,{1,1,5},40},&v));
    topology(v,cube);
    uint64_t h = UINT64_C(14695981039346656037);
    const zv_mesh mesh[] = {cube,oct};
    const zv_light lights[] = {sun,lamp};
    for (int i = 0; i < 2; ++i)
        for (int j = 0; j < 2; ++j) {
            uint64_t d = exercise(mesh[i],lights[j]);
            for (int k = 0; k < 8; ++k, d >>= 8)
                h = (h ^ (uint8_t)d) * UINT64_C(1099511628211);
        }
    assert(h == UINT64_C(0x2fc9d6b40215b9c5));
    printf("%016" PRIx64 "\n",h);
    return 0;
}
