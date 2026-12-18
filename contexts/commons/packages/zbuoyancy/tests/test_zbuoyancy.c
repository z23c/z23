/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbuoyancy/zbuoyancy.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void near(double got, double expected, double tolerance)
{
    assert(fabs(got-expected) < tolerance);
    uint64_t value = (uint64_t)llround(got*1e6);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static zb_vec rotate(zb_vec v, double w, double x, double y, double z)
{
    double a = 2*(y*v.z-z*v.y), b = 2*(z*v.x-x*v.z), c = 2*(x*v.y-y*v.x);
    return (zb_vec){v.x+w*a+y*c-z*b, v.y+w*b+z*a-x*c, v.z+w*c+x*b-y*a};
}

static void box(zb_triangle *faces, double length, double beam, double height,
                double angle, bool cube)
{
    static const int quads[][4] = {
        {0,1,5,4},{0,2,3,1},{0,4,6,2},{1,3,7,5},{4,5,7,6},{2,6,7,3}
    };
    zb_vec p[8];
    double u = sin(angle/2)/(cube ? sqrt(14) : 1);
    for (int i = 0; i < 8; ++i) {
        zb_vec v = {(i&1 ? 1 : -1)*length/2,(i&2 ? 1 : -1)*height/2,
                    (i&4 ? 1 : -1)*beam/2};
        p[i] = rotate(v,cos(angle/2),u,cube ? 2*u : 0,cube ? 3*u : 0);
    }
    for (int i = 0; i < 6; ++i) {
        const int *q = quads[i];
        faces[2*i] = (zb_triangle){p[q[0]],p[q[1]],p[q[2]]};
        faces[2*i+1] = (zb_triangle){p[q[0]],p[q[2]],p[q[3]]};
    }
}

static zb_result run(zb_body b, zb_triangle *faces, size_t n)
{
    zb_patch patches[24];
    zb_result r;
    assert(zb_evaluate(&b,faces,n,patches,24,&r) == ZB_OK);
    for (size_t i = 0; i < r.count; ++i) {
        assert(patches[i].source < n && patches[i].area > 0);
        if (!b.height) {
            assert(patches[i].face.a.y <= b.water_y+1e-12);
            assert(patches[i].face.b.y <= b.water_y+1e-12);
            assert(patches[i].face.c.y <= b.water_y+1e-12);
        }
    }
    return r;
}

static double slope(double x, double z, const void *context)
{
    (void)x;
    return z * *(const double *)context;
}

static void barge(zb_body b)
{
    zb_triangle faces[12];
    box(faces,8,4,2,0,false);
    b.water_y = 0.25;
    double d = 1.25;
    zb_result r = run(b,faces,10);
    assert(r.count == 14);
    near(r.volume,8*4*d,1e-11);
    near(r.center.y,b.water_y-d/2,1e-11);
    near(r.water_area,32,1e-11);
    near(r.bm_x,16/(12*d),1e-9);
    near(r.bm_z,64/(12*d),1e-9);
    near(r.buoyancy.y,1000*9.81*32*d,1e-8);
    double k = 0.25;
    b.height = slope;
    b.context = &k;
    b.center_of_mass = (zb_vec){1,0.4,0.5};
    r = run(b,faces,10);
    near(r.volume,32,1e-11);
    near(r.center.y,-11.0/24,1e-11);
    near(r.center.z,1.0/3,1e-11);
    near(r.ixx,32.0*16/12,1e-11);
    near(r.izz,32.0*64/12,1e-11);
    k = NAN;
    zb_patch p[24];
    assert(zb_evaluate(&b,faces,10,p,24,&r) == ZB_RANGE);
}

static void roll(zb_body b)
{
    zb_triangle faces[12];
    for (int sign = -1; sign <= 1; sign += 2) {
        double heel = sign*0.03;
        box(faces,8,4,2,heel,false);
        zb_result r = run(b,faces,10);
        assert(r.gm_x > 0 && r.righting.x*heel < 0);
        b.center_of_mass = rotate((zb_vec){0,0.95,0},cos(heel/2),sin(heel/2),0,0);
        r = run(b,faces,10);
        assert(r.gm_x < 0 && r.righting.x*heel > 0);
        b.center_of_mass = (zb_vec){};
    }
}

static void cube(zb_body b)
{
    zb_triangle faces[12];
    b.water_y = 4;
    for (int i = 0; i < 32; ++i) {
        box(faces,2,2,2,i*0.2,true);
        zb_result r = run(b,faces,12);
        near(r.volume,8,1e-10);
        near(r.center.y,0,1e-11);
        assert(r.water_area == 0 && r.count == 12);
    }
    b.center_of_mass.x = 1e20;
    near(run(b,faces,12).volume,8,1e-10);
    b.water_y = -4;
    assert(run(b,faces,12).volume == 0);
}

static void motion(zb_body b)
{
    zb_triangle faces[12];
    box(faces,2,2,2,0,false);
    b.pressure = 1;
    b.friction = 0.05;
    b.linear_damping = 3;
    b.angular_damping = 4;
    b.velocity.x = 2;
    zb_result r = run(b,faces,10);
    near(r.drag.x,-0.5*1000*4*(4+0.05*8),1e-9);
    near(r.damping.x,-6,1e-11);
    b.velocity.x *= 2;
    zb_result fast = run(b,faces,10);
    assert(fast.drag.x*b.velocity.x < 0);
    near(fast.drag.x,4*r.drag.x,1e-9);
    b.omega.z = 1;
    near(run(b,faces,10).damping_torque.z,-4,1e-11);
    b.velocity = (zb_vec){0,-2,0};
    b.omega.z = 0;
    b.slam_length = 0.5;
    box(faces,2,2,2,0.5,false);
    b.water_y = -1;
    double c = cos(0.5), s = sin(0.5), depth = c+s-1;
    double impulse = 2000*depth*(c*c/s+s*s/c);
    near(run(b,faces,12).impulse.y,impulse,1e-9);
    b.velocity.y = 2;
    assert(run(b,faces,12).impulse.y == 0);
}

static void guards(zb_body b)
{
    zb_triangle faces[12];
    box(faces,2,2,2,0,false);
    zb_patch p[24];
    zb_result r = {.count=37};
    assert(zb_evaluate(NULL,faces,12,p,24,&r) == ZB_INVALID);
    assert(zb_evaluate(&b,NULL,12,p,24,&r) == ZB_INVALID);
    assert(zb_evaluate(&b,faces,12,NULL,24,&r) == ZB_INVALID);
    assert(zb_evaluate(&b,faces,12,p,24,NULL) == ZB_INVALID);
    assert(zb_evaluate(&b,faces,12,p,1,&r) == ZB_CAPACITY);
    assert(zb_evaluate(&b,faces,12,p,SIZE_MAX,&r) == ZB_RANGE);
    assert(zb_evaluate(&b,faces,SIZE_MAX,p,24,&r) == ZB_RANGE);
    assert(zb_evaluate(&b,faces,12,p,24,(void *)&p[3]) == ZB_INVALID);
    assert(zb_evaluate(&b,(void *)p,12,p,24,&r) == ZB_INVALID);
    b.velocity.y = NAN;
    assert(zb_evaluate(&b,faces,12,p,24,&r) == ZB_INVALID);
    b.velocity.y = DBL_MAX;
    assert(zb_evaluate(&b,faces,12,p,24,&r) == ZB_INVALID);
    b.velocity.y = 0;
    faces[0].a.x = NAN;
    assert(zb_evaluate(&b,faces,12,p,24,&r) == ZB_RANGE);
    assert(r.count == 37);
}

int main(void)
{
    zb_body b = {.density=1000, .gravity=9.81};
    barge(b);
    roll(b);
    cube(b);
    motion(b);
    guards(b);
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
