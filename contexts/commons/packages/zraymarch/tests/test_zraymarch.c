/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zraymarch/zraymarch.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static void record(double x)
{
    uint64_t v = (uint64_t)llround(x*1000000);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)v) * UINT64_C(1099511628211);
        v >>= 8;
    }
}

static double field(const void *context, zr_vec p)
{
    return zr_sdf(*(const zr_shape *)context,p);
}

static const zr_shape sphere = {.kind=ZR_SPHERE,.scale=1,.radius=1};
static const zr_ray ray = {{0,0,-4},{0,0,1},0,10,1e-14,10000};

static void check(zr_shape shape, zr_vec origin, double t, zr_vec expected)
{
    zr_scene scene = {field,&shape};
    zr_ray r = ray;
    r.origin = origin;
    zr_hit h = zr_trace(scene,r,1);
    assert(h.status == ZR_HIT && fabs(h.t-t) < 1e-8);
    zr_vec n = zr_normal(scene,h.point,0x1p-27);
    assert(hypot(hypot(n.x-expected.x,n.y-expected.y),n.z-expected.z) < 1e-8);
    record(h.t);
    record(n.x);
    record(n.z);
}

static void geometry(void)
{
    check(sphere,(zr_vec){0.6,0,-4},3.2,(zr_vec){0.6,0,-0.8});
    zr_shape box = {.kind=ZR_BOX,.scale=2,.angles.y=acos(-1)/4,
                    .extent={2,1,0.4},.radius=0.1,.center.z=1};
    double c = sqrt(0.5);
    check(box,ray.origin,5-sqrt(2),(zr_vec){-c,0,-c});
    zr_shape cap = {.kind=ZR_CAPSULE,.scale=1,.extent.y=2,.radius=1};
    check(cap,(zr_vec){0,2.6,-4},3.2,(zr_vec){0,0.6,-0.8});
    zr_shape ring = {.kind=ZR_TORUS,.scale=1,.extent.x=2,.radius=0.5};
    check(ring,(zr_vec){0,0.3,-4},1.6,(zr_vec){0,0.6,-0.8});
    cap.kind = ZR_CYLINDER;
    assert(zr_sdf(cap,(zr_vec){4,6,0}) == 5);
    assert(zr_sdf(cap,(zr_vec){0}) == -1);
}

static void acceleration(void)
{
    zr_shape plane = {.kind=ZR_PLANE,.scale=1};
    zr_ray r = ray;
    r.origin.y = 3;
    r.direction = (zr_vec){0,-3,4};
    r.epsilon = 1e-16;
    zr_scene scene = {field,&plane};
    zr_hit a = zr_trace(scene,r,1), b = zr_trace(scene,r,1.2);
    assert(a.status == ZR_HIT && b.status == ZR_HIT);
    assert(a.t == b.t && fabs(a.t-5) < 1e-14 && b.samples < a.samples);
    scene.context = &sphere;
    r = ray;
    r.origin.x = 0.9999;
    a = zr_trace(scene,r,1);
    b = zr_trace(scene,r,1.9);
    double first = 4-sqrt(1-r.origin.x*r.origin.x);
    assert(a.status == ZR_HIT && b.status == ZR_HIT);
    assert(fabs(a.t-first) < 1e-10 && fabs(b.t-first) < 1e-10);
    assert(b.fallbacks == 1);
    b = zr_trace(scene,ray,1.9);
    assert(b.status == ZR_HIT && b.t == 3 && b.fallbacks == 1);
    r.origin.x = 1.0001;
    assert(zr_trace(scene,r,1.9).status == ZR_MISS);
    record(first);
}

static void oblique_sphere(void)
{
    zr_scene scene = {field,&sphere};
    zr_ray r = ray;
    r.origin = (zr_vec){0.96,0,-0.75};
    r.epsilon = 1e-16;
    zr_hit a = zr_trace(scene,r,1), b = zr_trace(scene,r,1.2);
    assert(a.status == ZR_HIT && b.status == ZR_HIT);
    assert(a.t == b.t && fabs(a.t-0.47) < 1e-14);
    assert(b.samples < a.samples);
}

static void blends(zr_curve curve)
{
    for (int i = -100; i <= 100; ++i) {
        double x = i/50.0, delta = 1e-6;
        zr_blend u = zr_csg(x,0,ZR_UNION,curve,1);
        assert(u.distance <= fmin(x,0) && u.h >= 0 && u.h <= 1);
        assert(fabs(zr_csg(x,0,ZR_UNION,curve,1e-12).distance-fmin(x,0)) < 1e-11);
        zr_blend l = zr_csg(x-delta,0,ZR_UNION,curve,1);
        zr_blend r = zr_csg(x+delta,0,ZR_UNION,curve,1);
        assert(fabs(l.h-r.h) < 2e-6);
        assert(fabs((r.distance-l.distance)/(2*delta)-u.h) < 1e-6);
        assert(zr_csg(-x,0,ZR_INTERSECTION,curve,1).distance == -u.distance);
        assert(zr_csg(0,x,ZR_SUBTRACTION,curve,1).distance == -u.distance);
        record(u.h);
        record(u.distance);
    }
    assert(zr_csg(1,2,ZR_SUBTRACTION,curve,0).distance == 1);
    assert(zr_csg(0,0,ZR_UNION,curve,1).h == 0.5);
}

/* Orthogonal half-spaces have signed distances x and y. */
static void gradients(zr_curve curve, zr_op op)
{
    const double d = 1e-6;
    for (int i = -5; i <= 5; ++i) {
        for (int j = -5; j <= 5; ++j) {
            double x = i/10.0, y = j/10.0;
            double dx = (zr_csg(x+d,y,op,curve,0.4).distance -
                         zr_csg(x-d,y,op,curve,0.4).distance)/(2*d);
            double dy = (zr_csg(x,y+d,op,curve,0.4).distance -
                         zr_csg(x,y-d,op,curve,0.4).distance)/(2*d);
            assert(hypot(dx,dy) <= 1+1e-6);
        }
    }
}

static double intersection(const void *context, zr_vec p)
{
    return zr_csg(p.x,p.y,ZR_INTERSECTION,*(const zr_curve *)context,0.4).distance;
}

static void smooth_surface(zr_curve curve)
{
    gradients(curve,ZR_UNION);
    gradients(curve,ZR_INTERSECTION);
    gradients(curve,ZR_SUBTRACTION);
    zr_scene scene = {intersection,&curve};
    zr_ray r = {{0.1,0.1,0},{-1,-1,0},0,1,1e-14,100};
    double root = curve == ZR_POLY ? -0.1 : -0.4*log(2);
    for (int i = 0; i < 2; ++i) {
        zr_hit hit = zr_trace(scene,r,i ? 1.9 : 1);
        assert(hit.status == ZR_HIT);
        assert(hit.fallbacks == (unsigned)i);
        assert(fabs(hit.point.x-root) <= r.epsilon);
        assert(fabs(hit.point.y-root) <= r.epsilon);
        double residual = intersection(&curve,hit.point);
        assert(residual >= 0 && residual <= r.epsilon);
    }
}

static void lighting(void)
{
    zr_scene scene = {field,&sphere};
    zr_ray r = ray;
    r.direction.z = -1;
    assert(zr_shadow(scene,r,5) == 1);
    assert(zr_shadow(scene,ray,5) == 0);
    r = ray;
    double last = 0;
    unsigned transition = 0;
    for (int i = 0; i <= 50; ++i) {
        r.origin.x = 1.01+i*0.02;
        double v = zr_shadow(scene,r,5);
        assert(v >= last && v <= 1);
        if (v > 0 && v < 1) ++transition;
        record(v);
        last = v;
    }
    assert(transition > 30 && last == 1);
    zr_vec p = {0,0,-1};
    assert(zr_ao(scene,p,p,0.25,4) == 1);
    assert(zr_ao(scene,p,ray.direction,0.25,4) == 0);
}

static void guards(void)
{
    zr_scene scene = {field,&sphere};
    zr_vec p[2] = {{0},{0,0,2}};
    double out[2] = {4,5};
    assert(!zr_batch(scene,NULL,2,out,2));
    assert(!zr_batch(scene,p,2,NULL,2));
    assert(!zr_batch(scene,p,2,out,1));
    assert(!zr_batch(scene,p,2,&p[1].x,2));
    assert(!zr_batch(scene,p,SIZE_MAX,out,SIZE_MAX));
    assert(out[0] == 4 && out[1] == 5);
    assert(zr_batch(scene,p,2,out,2) && out[0] == -1 && out[1] == 1);
    assert(zr_trace((zr_scene){0},ray,1).status == ZR_INVALID);
    assert(zr_trace(scene,ray,2).status == ZR_INVALID);
    assert(isnan(zr_sdf(sphere,(zr_vec){DBL_MAX,0,0})));
    assert(isnan(zr_csg(NAN,1,ZR_UNION,ZR_EXP,1).distance));
}

static void limits(void)
{
    zr_scene scene = {field,&sphere};
    zr_ray r = ray;
    r.budget = 1;
    assert(zr_trace(scene,r,1).status == ZR_LIMIT);
    assert(isnan(zr_shadow(scene,r,1)));
    r.direction.z = NAN;
    assert(zr_trace(scene,r,1).status == ZR_INVALID);
    assert(isnan(zr_normal(scene,ray.origin,0).x));
    assert(isnan(zr_ao(scene,ray.origin,ray.direction,1,0)));
    zr_shape bad = sphere;
    bad.scale = 0;
    assert(zr_trace((zr_scene){field,&bad},ray,1).status == ZR_INVALID);
}

int main(void)
{
    geometry();
    acceleration();
    oblique_sphere();
    blends(ZR_POLY);
    blends(ZR_EXP);
    smooth_surface(ZR_POLY);
    smooth_surface(ZR_EXP);
    lighting();
    guards();
    limits();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
