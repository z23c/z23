/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgjk/zgjk.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <float.h>

typedef zgjk_vec V;
typedef zgjk_shape Shape;
typedef zgjk_result Result;
static uint64_t digest = UINT64_C(14695981039346656037);

static double dot(V a, V b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static V sub(V a, V b) { return (V){a.x-b.x,a.y-b.y,a.z-b.z}; }
static V scale(V v, double t) { return (V){v.x*t,v.y*t,v.z*t}; }
static void near(double a, double b) { assert(fabs(a-b)<1e-9); }
static void same(V a, V b) { V d = sub(a,b); near(sqrt(dot(d,d)),0); }

static Shape shape(zgjk_kind k, double x)
{
    return (Shape){.kind=k,.rotation.w=1,.center.x=x,.half={1,1,1},
                   .radius=1,.half_height=1};
}

static V extreme(Shape s, V n)
{
    V p;
    assert(zgjk_support(&s,n,&p)==ZGJK_OK);
    return p;
}

static Result check(Shape a, Shape b, double gap)
{
    Result r, again;
    assert(zgjk_query(&a,&b,&r)==ZGJK_OK);
    near(r.distance,fmax(0,gap));
    near(r.depth,fmax(0,-gap));
    near(dot(r.normal,r.normal),1);
    same(sub(r.b,r.a),scale(r.normal,gap));
    near(dot(sub(extreme(a,r.normal),r.a),r.normal),0);
    near(dot(sub(extreme(b,scale(r.normal,-1)),r.b),r.normal),0);
    assert(zgjk_query(&a,&b,&again)==ZGJK_OK);
    assert(zgjk_digest(&r)==zgjk_digest(&again));
    digest = (digest ^ zgjk_digest(&r))*UINT64_C(1099511628211);
    return r;
}

static void axial(void)
{
    for (int i=0; i<3; ++i) {
        Shape a = shape(i==2 ? ZGJK_CAPSULE : ZGJK_SPHERE,0);
        Shape b = shape(i==0 ? ZGJK_SPHERE : ZGJK_BOX,0);
        for (int j=0; j<3; ++j) {
            b.center.x = 1.5+0.5*j;
            Result r = check(a,b,b.center.x-2);
            same(r.a,(V){1,0,0});
            same(r.b,(V){b.center.x-1,0,0});
            same(r.normal,(V){1,0,0});
        }
    }
}

static void rotated(void)
{
    Shape a = shape(ZGJK_BOX,0), b = a;
    b.rotation = (zgjk_quat){0,0,sin(0.125*acos(-1)),cos(0.125*acos(-1))};
    for (int i=0; i<3; ++i) {
        b.center.x = 1+sqrt(2)+0.25*(i-1);
        Result r = check(a,b,0.25*(i-1));
        same(r.normal,(V){1,0,0});
        same(r.a,(V){1,0,0});
        same(r.b,(V){b.center.x-sqrt(2),0,0});
    }
}

static void clouds(void)
{
    V points[8];
    for (int i=0; i<8; ++i)
        points[i] = (V){i&1 ? 1 : -1,i&2 ? 1 : -1,i&4 ? 1 : -1};
    Shape h = shape(ZGJK_HULL,0);
    h.points = points;
    h.count = h.capacity = 8;
    Shape c = shape(ZGJK_CYLINDER,3);
    for (int i=0; i<2; ++i) {
        Result r = check(h,c,c.center.x-2);
        near(r.a.x,1);
        assert(fabs(r.a.y)<=1 && fabs(r.a.z)<=1 && fabs(r.b.z)<=1);
        near(hypot(r.b.x-c.center.x,r.b.y),1);
        c.center.x = 1.6;
    }
    h.count = 2;
    check(h,h,0);
    h.count = 1;
    check(h,h,0);
}

static void boundary(void)
{
    Shape a = shape(ZGJK_SPHERE,0);
    check(a,a,-2);
    Shape b = shape(ZGJK_BOX,0);
    check(b,b,-2);
    check(a,b,-2);
    Shape c = shape(ZGJK_CAPSULE,0);
    check(c,c,-2);
    check(c,b,-2);
    Shape cylinder = shape(ZGJK_CYLINDER,0);
    check(cylinder,cylinder,-2);
    check(a,cylinder,-2);
    Shape cone = shape(ZGJK_CONE,1);
    same(extreme(cone,(V){0,0,1}),(V){1,0,1});
    same(extreme(cone,(V){3,4,0}),(V){1.6,0.8,-1});
    cone.center.x = 0;
    check(a,cone,-1-1/sqrt(5));
    check(cone,cone,-4/sqrt(5));
    c.rotation = (zgjk_quat){0,sqrt(0.5),0,sqrt(0.5)};
    same(extreme(c,(V){1,0,0}),(V){2,0,0});
}

static void tilted(void)
{
    Shape a = shape(ZGJK_CYLINDER,0), b = a;
    for (int k=34; k<=431; k+=397) {
        b.rotation = (zgjk_quat){sin(k*0.018),0,0,cos(k*0.018)};
        b.center = (V){0.004*k,0.3*sin(k),0.6*cos(k*0.38)};
        Result r;
        assert(zgjk_query(&a,&b,&r)==ZGJK_OK);
        assert(r.depth>0);
        same(sub(r.a,r.b),scale(r.normal,r.depth));
        near(dot(sub(extreme(a,r.normal),r.a),r.normal),0);
        near(dot(sub(extreme(b,scale(r.normal,-1)),r.b),r.normal),0);
    }
}

static void sweep(void)
{
    Shape a = shape(ZGJK_SPHERE,0), b = shape(ZGJK_BOX,4);
    Result r;
    assert(zgjk_cast(&a,&b,(V){5,0,0},&r)==ZGJK_OK);
    near(r.time,0.4);
    same(r.a,(V){3,0,0});
    same(r.b,r.a);
    assert(zgjk_cast(&a,&b,(V){-1,0,0},&r)==ZGJK_MISS);
    assert(zgjk_cast(&a,&b,(V){-1e15,0,0},&r)==ZGJK_MISS);
    assert(zgjk_cast(&a,&b,(V){1e15,0,0},&r)==ZGJK_OK);
    near(r.time*1e15,2);
    same(r.a,r.b);
    assert(zgjk_cast(&a,&b,(V){1,0,0},&r)==ZGJK_MISS);
    assert(zgjk_cast(&a,&a,(V){0},&r)==ZGJK_OK);
    near(r.time,0);
    uint64_t h = zgjk_digest(&r);
    r.time = 1;
    assert(h != zgjk_digest(&r));
    b = shape(ZGJK_BOX,5);
    b.center.y = 2;
    assert(zgjk_cast(&a,&b,(V){10,0,0},&r)==ZGJK_OK);
    near(r.time,0.4);
    same(r.a,(V){4,1,0});
    same(r.b,r.a);
    Shape c = shape(ZGJK_CAPSULE,0);
    b.center.y = 0;
    assert(zgjk_cast(&c,&b,(V){6,0,0},&r)==ZGJK_OK);
    near(r.time,0.5);
    b = shape(ZGJK_SPHERE,5);
    b.center.y = 2;
    assert(zgjk_cast(&a,&b,(V){10,0,0},&r)==ZGJK_OK);
    near(r.time,0.5);
    same(r.a,(V){5,1,0});
    same(r.a,r.b);
    b = shape(ZGJK_SPHERE,3);
    assert(zgjk_cast(&a,&b,(V){-1e15,0,0},&r)==ZGJK_MISS);
}

static void invalid(void)
{
    Shape a = shape(ZGJK_SPHERE,0), b = a;
    Result r;
    assert(zgjk_query(NULL,&b,&r)==ZGJK_INVALID);
    assert(zgjk_query(&a,&b,NULL)==ZGJK_INVALID);
    assert(zgjk_support(&a,(V){1,0,0},&a.center)==ZGJK_INVALID);
    assert(zgjk_support(&a,(V){NAN,0,0},&r.a)==ZGJK_INVALID);
    assert(zgjk_cast(&a,&b,(V){INFINITY,0,0},&r)==ZGJK_INVALID);
    b.radius = -1;
    assert(zgjk_query(&a,&b,&r)==ZGJK_INVALID);
    b.radius = DBL_MAX;
    assert(zgjk_query(&a,&b,&r)==ZGJK_INVALID);
    b = a;
    b.rotation.w = 2;
    assert(zgjk_query(&a,&b,&r)==ZGJK_INVALID);
    b = shape(ZGJK_HULL,0);
    assert(zgjk_query(&a,&b,&r)==ZGJK_INVALID);
    b.points = &r.a;
    b.count = 1;
    assert(zgjk_query(&a,&b,&r)==ZGJK_INVALID);
    b.capacity = 1;
    assert(zgjk_query(&a,&b,&r)==ZGJK_INVALID);
    b.count = b.capacity = SIZE_MAX;
    assert(zgjk_query(&a,&b,&r)==ZGJK_INVALID);
}

int main(void)
{
    axial();
    rotated();
    clouds();
    boundary();
    tilted();
    sweep();
    invalid();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
