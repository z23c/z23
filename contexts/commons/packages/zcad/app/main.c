// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zcad/zcad.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static struct zcad_mesh mesh;
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double v)
{
    uint64_t bits = (uint64_t)llround(v*1e9);
    for (unsigned i = 0; i < 8; ++i) {
        digest ^= bits & 255;
        digest *= UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static bool solve(struct zcad_sketch *s)
{
    struct zcad_result r = zcad_sketch_solve(s);
    if (!r.converged || !(r.max_residual < 1e-10))
        return false;
    for (size_t i = 0; i < s->point_count; ++i) {
        record(s->points[i].x);
        record(s->points[i].y);
    }
    return true;
}

static bool triangle(void)
{
    struct zcad_sketch t = {
        .point_count=3, .constraint_count=5,
        .points={{0,0,true},{2.8,0.2,false},{3.1,3.7,false}},
        .constraints={
            {ZCAD_CON_HORIZONTAL,0,1,0,0,0,0},
            {ZCAD_CON_DISTANCE,0,1,0,0,3,0},
            {ZCAD_CON_DISTANCE,1,2,0,0,4,0},
            {ZCAD_CON_DISTANCE,0,2,0,0,5,0},
            {ZCAD_CON_PERPENDICULAR,0,1,1,2,0,0}
        }
    };
    if (!solve(&t) || fabs(t.points[2].y-4) >= 1e-10)
        return false;
    t.constraint_count = 2;
    t.constraints[0] = (struct zcad_constraint){ZCAD_CON_DISTANCE,0,1,0,0,1,0};
    t.constraints[1].value = 5;
    return !zcad_sketch_solve(&t).converged;
}

static bool volume(double expected)
{
    double sum = 0;
    for (size_t i = 0; i < mesh.count; ++i) {
        struct zcad_triangle t = mesh.triangles[i];
        struct zcad_vec a = t.v0, b = t.v1, c = t.v2;
        sum += a.x*(b.y*c.z-b.z*c.y) + a.y*(b.z*c.x-b.x*c.z)
             + a.z*(b.x*c.y-b.y*c.x);
        record(a.x); record(a.y); record(a.z);
        record(b.x); record(b.y); record(b.z);
        record(c.x); record(c.y); record(c.z);
    }
    printf("Signed volume %.12f m^3\n", sum/6);
    return fabs(sum/6-expected) < 1e-10;
}

static bool rectangle(void)
{
    struct zcad_param_table params = {};
    if (!zcad_param_add(&params,"width",1,0.1,3) || !zcad_param_set(&params,"width",2))
        return false;
    struct zcad_sketch s = {
        .point_count=4, .constraint_count=7,
        .points={{0,0,true},{1.8,0.1,false},{2.2,1.4,false},{0.1,1.6,false}},
        .constraints={
            {ZCAD_CON_HORIZONTAL,0,1,0,0,0,0},
            {ZCAD_CON_VERTICAL,1,2,0,0,0,0},
            {ZCAD_CON_HORIZONTAL,2,3,0,0,0,0},
            {ZCAD_CON_VERTICAL,3,0,0,0,0,0},
            {ZCAD_CON_PERPENDICULAR,0,1,1,2,0,0},
            {ZCAD_CON_DISTANCE,0,1,0,0,params.entries[0].value,0},
            {ZCAD_CON_DISTANCE,1,2,0,0,1.5,0}
        }
    };
    if (!solve(&s))
        return false;
    struct zcad_xy p[4];
    for (size_t i = 0; i < 4; ++i)
        p[i] = (struct zcad_xy){s.points[i].x,s.points[i].y};
    return zcad_extrude_profile(p,4,0.5,&mesh) && volume(1.5);
}

static bool mate(void)
{
    struct zcad_face a = {{4,2,1},{0,1,0}}, b = {{1,2,3},{0,0,1}};
    struct zcad_transform t;
    if (!zcad_mate_coaxial_planar(a,b,&t))
        return false;
    double target[] = {4,2,1};
    for (size_t i = 0; i < 3; ++i) {
        double *r = t.rot+3*i;
        double pos = r[0]+2*r[1]+3*r[2]+t.trans[i];
        if (fabs(pos-target[i]) >= 1e-12 || fabs(r[2]-(i==1)) >= 1e-12)
            return false;
        record(t.trans[i]);
        for (size_t j = 0; j < 3; ++j)
            record(r[j]);
    }
    return true;
}

int main(void)
{
    struct zcad_xy cylinder[] = {{1,0},{1,2}};
    if (!triangle() || !rectangle() ||
        !zcad_revolve_profile(cylinder,2,64,&mesh) ||
        !volume(64*sin(2*acos(-1.0)/64)) || !mate())
        return 1;
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
