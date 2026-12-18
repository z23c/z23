/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdualquat/zdualquat.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

typedef zdq_pose P;
typedef zdq_quat Q;
typedef zdq_vec V;

static P pose(Q r, V t)
{
    P p;
    assert(zdq_make(r, t, &p));
    return p;
}

static P negative(P p)
{
    Q a = p.real, b = p.dual;
    return (P){{-a.w,-a.x,-a.y,-a.z}, {-b.w,-b.x,-b.y,-b.z}};
}

static void near(V a, V b)
{
    assert(hypot(hypot(a.x-b.x,a.y-b.y),a.z-b.z) < 1e-12);
}

static void check_matrix(P p, zdq_matrix expected)
{
    zdq_matrix actual;
    assert(zdq_to_matrix(p, &actual));
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j)
            assert(fabs(actual.m[i][j]-expected.m[i][j]) < 1e-12);
}

static void algebra(void)
{
    P a = pose((Q){1,0,0,1}, (V){2,-1,3});
    P b = pose((Q){1,1,0,0}, (V){4,5,-2});
    zdq_matrix x = {{{0,-1,0,2},{1,0,0,-1},{0,0,1,3},{0,0,0,1}}};
    zdq_matrix y = {{{1,0,0,4},{0,0,-1,5},{0,1,0,-2},{0,0,0,1}}};
    zdq_matrix id = {{{1,0,0,0},{0,1,0,0},{0,0,1,0},{0,0,0,1}}};
    zdq_matrix m = {0};
    check_matrix(a,x);
    check_matrix(b,y);
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j)
            for (int k = 0; k < 4; ++k)
                m.m[i][j] += x.m[i][k]*y.m[k][j];
    P c, inv, product;
    assert(zdq_mul(a,b,&c));
    check_matrix(c,m);
    assert(zdq_from_matrix(m,&product));
    check_matrix(product,m);
    assert(zdq_inverse(c,&inv) && zdq_mul(c,inv,&product));
    check_matrix(product,id);
    double v[] = {2,-3,4,1}, u[3] = {0};
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 4; ++j)
            u[i] += m.m[i][j]*v[j];
    V p;
    assert(zdq_point(c,(V){2,-3,4},&p));
    near(p,(V){u[0],u[1],u[2]});
    assert(zdq_point(inv,p,&p));
    near(p,(V){2,-3,4});
    assert(zdq_direction(c,p,&p));
    near(p,(V){4,2,-3});
    id.m[0][0] = -1;
    assert(!zdq_from_matrix(id,&c));
}

static void screw(void)
{
    P a = pose((Q){1,0,0,0},(V){3,1,2});
    P b = pose((Q){1,0,0,1},(V){5,-1,6});
    P p;
    zdq_matrix m;
    for (int i = 0; i <= 128; ++i) {
        double t = i/128.0, angle = acos(-1.0)*t/2;
        assert(zdq_sclerp(a,negative(b),t,&p));
        Q r = p.real, d = p.dual;
        assert(fabs(r.w*r.w+r.x*r.x+r.y*r.y+r.z*r.z-1) < 1e-12);
        assert(fabs(r.w*d.w+r.x*d.x+r.y*d.y+r.z*d.z) < 1e-12);
        V v;
        assert(zdq_point(p,(V){3,0,0},&v));
        near(v,(V){5+cos(angle),1+sin(angle),2+4*t});
        if (i == 0 || i == 128) {
            assert(zdq_to_matrix(i ? b : a,&m));
            check_matrix(p,m);
        }
    }
    assert(zdq_sclerp(b,negative(b),0.4,&p));
    check_matrix(p,m);
    P end = pose(a.real,(V){7,3,0});
    assert(zdq_sclerp(a,end,0.5,&p));
    V v;
    assert(zdq_point(p,(V){0},&v));
    near(v,(V){5,2,1});
}

static void large_translation(void)
{
    Q r = {7,2,3,4};
    P p = pose(r,(V){1e5,-2e5,3e5}), mid;
    V v;
    /* The normalized rotation maps (39,0,0) to (14,34,-13). */
    assert(zdq_point(p,(V){39,0,0},&v));
    assert(hypot(hypot(v.x-100014,v.y+199966),v.z-299987) < 1e-9);
    assert(zdq_sclerp(pose(r,(V){0}),p,0.5,&mid));
    assert(zdq_point(mid,(V){39,0,0},&v));
    assert(hypot(hypot(v.x-50014,v.y+99966),v.z-149987) < 1e-9);
    p.dual.w += 1e-5;
    assert(!zdq_point(p,(V){0},&v));
}

static uint64_t twist(void)
{
    P bones[] = {pose((Q){1,0,0,0},(V){0}), pose((Q){0,0,0,1},(V){0})};
    enum { N = 32 };
    zdq_vertex in[N], out[N];
    double weights[2*N];
    for (int i = 0; i < N; ++i) {
        double a = 2*acos(-1.0)*i/N;
        in[i] = (zdq_vertex){{cos(a),sin(a),0.5},{cos(a),sin(a),0}};
        weights[2*i] = weights[2*i+1] = 0.5;
    }
    assert(zdq_skin(bones,2,weights,2*N,in,N,out,N));
    for (int i = 0; i < N; ++i) {
        V a = in[i].point, b, p = out[i].point;
        assert(zdq_point(bones[1],a,&b));
        assert(hypot((a.x+b.x)/2,(a.y+b.y)/2) < 1e-12);
        assert(fabs(hypot(p.x,p.y)-1) < 1e-11);
        near(p,(V){-a.y,a.x,0.5});
        near(out[i].normal,(V){-a.y,a.x,0});
    }
    P half;
    bones[1] = negative(bones[1]);
    assert(zdq_sclerp(bones[0],bones[1],0.5,&half));
    V mid;
    assert(zdq_point(half,in[0].point,&mid));
    near(mid,out[0].point);
    assert(zdq_blend(bones,weights,2,&half));
    assert(zdq_point(half,in[0].point,&mid));
    near(mid,out[0].point);
    uint64_t h, repeat;
    assert(zdq_digest(out,N,&h) && zdq_digest(out,N,&repeat) && h == repeat);
    out[0].normal.x += 1;
    assert(zdq_digest(out,N,&repeat) && h != repeat);
    return h;
}

static void dominant(void)
{
    P a = pose((Q){1,0,0,0},(V){0});
    P b = pose((Q){1,0,0,2},(V){1,2,3});
    P c = pose((Q){1,0,0,-2},(V){0});
    P bones[] = {a, negative(b), c}, p;
    double weights[] = {1,3,2};
    assert(zdq_blend(bones,weights,3,&p));
    assert(p.real.z < 0);
    zdq_matrix m;
    assert(zdq_to_matrix(p,&m));
    bones[1] = b;
    assert(zdq_blend(bones,weights,3,&p));
    check_matrix(p,m);
    bones[0] = negative(b);
    assert(zdq_blend(bones,weights,2,&p));
    assert(zdq_to_matrix(b,&m));
    check_matrix(p,m);
}

static void guards(void)
{
    P a = pose((Q){1,0,0,0},(V){0}), p;
    zdq_vertex in[3] = {{{1,0,-0.0},{1,0,0}}}, out[2];
    double w[] = {1,1};
    uint64_t h;
    assert(zdq_digest(in,1,&h) && h == UINT64_C(0xbe19a168b74b7f05));
    assert(!zdq_digest(in,SIZE_MAX,&h) && !zdq_digest(in,1,NULL));
    assert(zdq_make((Q){DBL_MAX,DBL_MAX,0,0},(V){0},&p));
    assert(zdq_make((Q){DBL_TRUE_MIN,DBL_TRUE_MIN,0,0},(V){0},&p));
    assert(!zdq_make((Q){0},(V){0},&p) && !zdq_normalize((P){0},&p));
    assert(!zdq_make(a.real,(V){NAN,0,0},&p));
    assert(!zdq_sclerp(a,a,NAN,&p) && !zdq_sclerp(a,a,-1,&p));
    assert(!zdq_mul(a,a,NULL) && !zdq_inverse((P){0},&p));
    assert(!zdq_blend(&a,(double[]){0},1,&p));
    assert(!zdq_blend(&a,(double[]){NAN},1,&p));
    assert(!zdq_blend(&a,(double[]){-1},1,&p));
    assert(!zdq_skin(&a,1,w,2,in,2,out,1));
    assert(!zdq_skin(&a,1,w,1,in,2,out,2));
    assert(!zdq_skin(&a,1,w,2,in,2,in+1,2));
    assert(!zdq_skin(&a,1,w,2,in,2,in,2));
    assert(!zdq_skin(NULL,1,w,2,in,2,out,2));
    assert(!zdq_skin(&a,1,NULL,2,in,2,out,2));
    assert(!zdq_skin(&a,1,w,2,in,SIZE_MAX,out,SIZE_MAX));
    assert(!zdq_skin(&a,SIZE_MAX,w,2,in,2,out,2));
    in[0].normal.y = NAN;
    assert(!zdq_skin(&a,1,w,2,in,2,out,2) && !zdq_digest(in,2,&h));
    p = pose(a.real,(V){DBL_MAX,0,0});
    assert(!zdq_point(p,(V){DBL_MAX,0,0},&in[0].point));
    assert(!zdq_mul(p,p,&a));
}

int main(void)
{
    algebra();
    screw();
    large_translation();
    dominant();
    guards();
    printf("%016" PRIx64 "\n", twist());
    return 0;
}
