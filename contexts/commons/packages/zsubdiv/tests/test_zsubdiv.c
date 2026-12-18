/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zsubdiv/zsubdiv.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static zs_mesh a, b;
static zs_work w;
static uint64_t digest = UINT64_C(14695981039346656037);

static void hash(double x)
{
    uint64_t v = (uint64_t)llround(x*1e9);
    for (int i = 0; i < 8; ++i) {
        digest ^= (uint8_t)(v >> (8*i));
        digest *= UINT64_C(1099511628211);
    }
}

static void mesh(int n, int f, int width, const zs_vec *p, const int *indices)
{
    memset(&a,0,sizeof a);
    a.vertices = n;
    a.faces = f;
    a.corners = f*width;
    for (int i = 0; i <= f; ++i) a.offset[i] = i*width;
    memcpy(a.point,p,n*sizeof *p);
    memcpy(a.index,indices,a.corners*sizeof *indices);
}

static void solid(zs_scheme s)
{
    const zs_vec cube[] = {
        {-.5,-.5,-.5},{.5,-.5,-.5},{.5,.5,-.5},{-.5,.5,-.5},
        {-.5,-.5,.5},{.5,-.5,.5},{.5,.5,.5},{-.5,.5,.5}
    };
    const int quads[] = {0,3,2,1, 4,5,6,7, 0,1,5,4, 1,2,6,5, 2,3,7,6, 3,0,4,7};
    const zs_vec octa[] = {{1,0,0},{0,1,0},{-1,0,0},{0,-1,0},{0,0,1},{0,0,-1}};
    const int tris[] = {4,0,1,4,1,2,4,2,3,4,3,0,5,1,0,5,2,1,5,3,2,5,0,3};
    if (s) mesh(6,8,3,octa,tris);
    else mesh(8,6,4,cube,quads);
}

static double error(zs_vec p, zs_vec q)
{
    return fmax(fabs(p.x-q.x),fmax(fabs(p.y-q.y),fabs(p.z-q.z)));
}

static zs_vec mul(zs_vec p, double k)
{
    return (zs_vec){p.x*k,p.y*k,p.z*k};
}

static void contains(zs_vec q)
{
    for (int i = 0; i < a.vertices; ++i)
        if (error(q,a.point[i]) < 2e-14) return;
    assert(false);
}

static void symmetry(zs_scheme s)
{
    zs_stats t;
    assert(zs_validate(&a,s,&w,&t));
    assert(t.euler == 2 && t.boundary == 0 && a.vertices-t.edges+a.faces == 2);
    zs_vec sum = {0};
    for (int i = 0; i < a.vertices; ++i) {
        zs_vec p = a.point[i];
        contains((zs_vec){-p.x,p.y,p.z});
        contains((zs_vec){p.y,p.x,p.z});
        contains((zs_vec){p.z,p.y,p.x});
        sum.x += p.x;
        sum.y += p.y;
        sum.z += p.z;
        hash(p.x);
        hash(p.y);
        hash(p.z);
    }
    assert(error(mul(sum,1.0/a.vertices),(zs_vec){0}) < 2e-15);
}

static zs_sample sample(const zs_mesh *m, zs_scheme s, int v)
{
    zs_sample o;
    assert(zs_limit(m,s,&w,v,&o));
    return o;
}

static void convergence(zs_scheme s)
{
    solid(s);
    zs_vec original[8];
    memcpy(original,a.point,sizeof original);
    double last = 1, radius = s == ZS_LOOP ? 24.0/55 : .5;
    for (int level = 0; level <= 4; ++level) {
        symmetry(s);
        for (int i = 0; i < (s ? 6 : 8); ++i) {
            zs_sample o = sample(&a,s,i);
            zs_vec target = mul(original[i],radius);
            assert(error(o.position,target) < 1e-14);
            assert(o.regular_frame);
            assert(error(o.normal,mul(original[i],s ? 1 : 2/sqrt(3))) < 1e-14);
            double d = error(a.point[i],target);
            assert(d < last);
            if (level == 3 && !s) assert(d < .001);
        }
        last = error(a.point[0],mul(original[0],radius));
        if (level != 4) {
            assert(zs_refine(&a,s,&w,&b));
            a = b;
        }
    }
    assert(!zs_refine(&a,s,&w,&b));
}

static void invariant(zs_scheme s)
{
    zs_sample o = sample(&a,s,0);
    assert(zs_refine(&a,s,&w,&b));
    zs_sample q = sample(&b,s,0);
    assert(error(o.position,q.position) < 2e-14);
    assert(o.regular_frame == q.regular_frame);
    if (q.regular_frame) assert(error(o.normal,q.normal) < 2e-13);
}

static void creases(zs_scheme s)
{
    solid(s);
    a.point[2].z += .31;
    a.point[3].x += .13;
    invariant(s);
    zs_stats t;
    assert(zs_validate(&a,s,&w,&t));
    for (int i = 0; i < a.corners; ++i) {
        int v = a.index[i], u = a.index[w.next[i]];
        if ((v == 0 && u == 1) || (v == 1 && u == 0)) a.sharp[i] = INFINITY;
    }
    invariant(s);
    assert(!sample(&a,s,0).regular_frame);
    for (int i = 0; i < a.corners; ++i) a.sharp[i] = 1.5;
    invariant(s);
    assert(error(a.point[0],b.point[0]) == 0 && b.sharp[0] == .5);
    a = b;
    invariant(s);
    assert(b.sharp[0] == 0);
    zs_vec half = b.point[0], edge = b.point[a.vertices];
    for (int i = 0; i < a.corners; ++i) a.sharp[i] = 0;
    assert(zs_refine(&a,s,&w,&b));
    zs_vec p = a.point[0], q = b.point[0];
    assert(error(half,(zs_vec){(p.x+q.x)/2,(p.y+q.y)/2,(p.z+q.z)/2}) < 1e-14);
    assert(error(edge,b.point[a.vertices]) > 1e-4);
    zs_vec u = a.point[a.index[0]], v = a.point[a.index[1]];
    zs_vec mid = mul((zs_vec){u.x+v.x,u.y+v.y,u.z+v.z},.5);
    q = b.point[a.vertices];
    assert(error(edge,mul((zs_vec){mid.x+q.x,mid.y+q.y,mid.z+q.z},.5)) < 1e-14);
}

static void crease_pair(zs_scheme s)
{
    solid(s);
    zs_stats t;
    assert(zs_validate(&a,s,&w,&t));
    for (int i = 0; i < a.corners; ++i) {
        int x = a.index[i], y = a.index[w.next[i]];
        if ((x == 0 || y == 0) && (x+y == 1 || x+y == 3)) a.sharp[i] = INFINITY;
    }
    invariant(s);
    zs_sample o = sample(&a,s,0);
    assert(!o.regular_frame);
    assert(fabs(o.position.x-(s ? 2.0/3 : -1.0/3)) < 1e-14);
    assert(b.point[0].x == (s ? .75 : -.375));
    for (int i = 0; i < a.corners; ++i) a.sharp[i] = 64;
    assert(sample(&a,s,0).regular_frame);
}

static void sharp_cube(void)
{
    solid(ZS_CATMARK);
    assert(zs_refine(&a,ZS_CATMARK,&w,&b));
    assert(b.point[8].x == -.375 && b.point[8].z == -.375);
    for (int i = 0; i < a.corners; ++i) a.sharp[i] = INFINITY;
    for (int k = 0; k < 3; ++k) {
        assert(zs_refine(&a,ZS_CATMARK,&w,&b));
        zs_vec p = b.point[a.vertices];
        assert(p.x == -.5 && p.z == -.5 && p.y == -.5+ldexp(.5,-k));
        assert(error(b.point[0],a.point[0]) == 0);
        assert(isinf(b.sharp[0]));
        a = b;
    }
}

static void boundary(zs_scheme s)
{
    const zs_vec p[] = {{0,0,0},{2,0,0},{2,2,1},{1,3,0},{0,2,0}};
    const int indices[] = {0,1,2,3,4};
    int n = s ? 3 : 5;
    mesh(n,1,n,p,indices);
    zs_stats t;
    assert(zs_validate(&a,s,&w,&t) && t.euler == 1 && t.boundary == n);
    invariant(s);
    assert(error(b.point[n],(zs_vec){1,0,0}) == 0);
    assert(b.point[0].y == .25 && b.point[0].x == (s ? .5 : .25));
    assert(fabs(sample(&a,s,0).position.y-1.0/3) < 1e-15);
    if (!s) assert(error(b.point[10],(zs_vec){1,1.4,.2}) < 1e-15);
    a = b;
    assert(zs_refine(&a,s,&w,&b));
    assert(error(sample(&a,s,n).normal,sample(&b,s,n).normal) < 1e-14);
}

static void guards(void)
{
    zs_stats t;
    zs_sample o;
    solid(ZS_CATMARK);
    assert(!zs_refine(NULL,ZS_CATMARK,&w,&b));
    assert(!zs_refine(&a,ZS_CATMARK,&w,&a));
    assert(!zs_validate(&a,ZS_CATMARK,NULL,&t));
    assert(!zs_validate(&a,ZS_CATMARK,&w,NULL));
    assert(!zs_limit(&a,ZS_CATMARK,&w,8,&o));
    assert(!zs_limit(&a,ZS_CATMARK,&w,0,NULL));
    assert(!zs_limit(&a,ZS_CATMARK,&w,0,(zs_sample *)(void *)a.point));
    assert(!zs_validate(&a,ZS_LOOP,&w,&t));
    a.index[0] = 8;
    assert(!zs_validate(&a,ZS_CATMARK,&w,&t));
    a.index[0] = 0;
    a.point[0].x = NAN;
    assert(!zs_validate(&a,ZS_CATMARK,&w,&t));
    solid(ZS_CATMARK);
    a.sharp[0] = NAN;
    assert(!zs_validate(&a,ZS_CATMARK,&w,&t));
    a.corners = ZS_CORNERS+1;
    assert(!zs_validate(&a,ZS_CATMARK,&w,&t));
    const zs_vec p[5] = {0};
    const int triple[] = {0,1,2,1,0,3,0,1,4}, bow[] = {0,1,2,0,3,4};
    mesh(5,3,3,p,triple);
    assert(!zs_validate(&a,ZS_LOOP,&w,&t));
    mesh(5,2,3,p,bow);
    assert(!zs_validate(&a,ZS_LOOP,&w,&t));
}

static void high_valence(void)
{
    enum { n = 257 };
    memset(&a,0,sizeof a);
    a.vertices = n+1;
    a.faces = n;
    a.corners = 3*n;
    for (int i = 0; i < n; ++i) {
        a.index[3*i+1] = i+1;
        a.index[3*i+2] = (i+1)%n+1;
        a.offset[i+1] = 3*(i+1);
    }
    a.point[0].x = DBL_MAX/65536;
    double x = sample(&a,ZS_CATMARK,0).position.x;
    assert(isfinite(x) && x > .9*a.point[0].x);
}

int main(void)
{
    for (int i = ZS_CATMARK; i <= ZS_WARREN; ++i) {
        convergence(i);
        creases(i);
        crease_pair(i);
        boundary(i);
    }
    sharp_cube();
    guards();
    high_valence();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
