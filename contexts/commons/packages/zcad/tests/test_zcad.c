// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zcad/zcad.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

typedef struct zcad_vec Vec;
typedef struct zcad_xy XY;
typedef struct zcad_constraint Con;
static struct zcad_mesh mesh;
static const struct zcad_mesh empty;

static void parameters(void)
{
    struct zcad_param_table t = {};
    assert(zcad_param_add(&t,"width",1,0,2));
    assert(!zcad_param_add(&t,"width",1,0,2));
    assert(!zcad_param_add(&t,"123456789012345678901234",1,0,2));
    assert(!zcad_param_add(&t,"bad",1,NAN,2));
    assert(zcad_param_set(&t,"width",2));
    assert(!zcad_param_set(&t,"width",2.1));
    assert(!zcad_param_set(&t,"width",-1));
    assert(!zcad_param_set(&t,"width",INFINITY));
    assert(t.count == 1 && t.entries[0].revision == 2 && t.entries[0].value == 2);
    t.entries[0].revision = UINT64_MAX;
    assert(!zcad_param_set(&t,"width",1));
}

static void check_solution(struct zcad_sketch *s, double w, double h)
{
    struct zcad_result r = zcad_sketch_solve(s);
    assert(r.converged && r.iterations && r.max_residual < 1e-10);
    assert(fabs(s->points[1].x-w) < 1e-10 && fabs(s->points[1].y) < 1e-10);
    assert(fabs(s->points[2].x-w) < 1e-10 && fabs(s->points[2].y-h) < 1e-10);
}

static void sketches(void)
{
    struct zcad_sketch s = {
        .point_count=3, .constraint_count=5,
        .points={{0,0,true},{3.2,-0.2,false},{2.7,4.2,false}},
        .constraints={
            {ZCAD_CON_HORIZONTAL,0,1,0,0,0,0},
            {ZCAD_CON_DISTANCE,0,1,0,0,3,0},
            {ZCAD_CON_DISTANCE,1,2,0,0,4,0},
            {ZCAD_CON_PERPENDICULAR,0,1,1,2,0,0},
            {ZCAD_CON_DISTANCE,0,2,0,0,5,0}
        }
    };
    check_solution(&s,3,4);
    s.point_count = 4;
    s.points[3] = (struct zcad_point){-0.1,1.6,false};
    s.constraints[1].value = 2;
    s.constraints[2].value = 1.5;
    s.constraints[4] = (Con){ZCAD_CON_VERTICAL,1,2,0,0,0,0};
    s.constraints[5] = (Con){ZCAD_CON_VERTICAL,3,0,0,0,0,0};
    s.constraints[6] = (Con){ZCAD_CON_HORIZONTAL,2,3,0,0,0,0};
    s.constraint_count = 7;
    check_solution(&s,2,1.5);
    assert(fabs(s.points[3].x) < 1e-10 && fabs(s.points[3].y-1.5) < 1e-10);
    s.constraints[0] = (Con){ZCAD_CON_DISTANCE,0,1,0,0,1,0};
    s.constraints[1].value = 5;
    s.constraint_count = 2;
    double old = s.points[1].x;
    struct zcad_result r = zcad_sketch_solve(&s);
    assert(!r.converged && !r.iterations && !r.max_residual);
    assert(s.points[1].x == old);
    s.constraints[0].a = SIZE_MAX;
    assert(!zcad_sketch_solve(&s).converged);
    s.constraint_count = 0;
    s.points[1].x = NAN;
    assert(!zcad_sketch_solve(&s).converged);
    s.point_count = 33;
    assert(!zcad_sketch_solve(&s).converged);
}

static void circle(void)
{
    struct zcad_sketch s = {
        .point_count=5, .constraint_count=4,
        .points={{0,0,true},{1,0,true},{0.2,1,false},{2,1.2,false},{2,1,false}},
        .constraints={
            {ZCAD_CON_FIXED_XY,2,0,0,0,0,1},
            {ZCAD_CON_PARALLEL,0,1,2,3,0,0},
            {ZCAD_CON_POINT_ON_CIRCLE,3,2,0,0,3,0},
            {ZCAD_CON_COINCIDENT,4,3,0,0,0,0}
        }
    };
    assert(zcad_sketch_solve(&s).converged);
    assert(fabs(s.points[4].x-3) < 1e-10 && fabs(s.points[4].y-1) < 1e-10);
}

static bool same(Vec a, Vec b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static size_t matches(Vec a, Vec b)
{
    size_t count = 0;
    for (size_t i = 0; i < mesh.count; ++i) {
        struct zcad_triangle t = mesh.triangles[i];
        count += same(a,t.v0) && same(b,t.v1);
        count += same(a,t.v1) && same(b,t.v2);
        count += same(a,t.v2) && same(b,t.v0);
    }
    return count;
}

static void closed(double volume)
{
    double sum = 0;
    for (size_t i = 0; i < mesh.count; ++i) {
        struct zcad_triangle t = mesh.triangles[i];
        Vec a = t.v0, b = t.v1, c = t.v2;
        assert(matches(b,a)==1 && matches(c,b)==1 && matches(a,c)==1);
        sum += a.x*(b.y*c.z-b.z*c.y) + b.x*(c.y*a.z-c.z*a.y)
             + c.x*(a.y*b.z-a.z*b.y);
    }
    assert(fabs(sum/6-volume) < 1e-10);
}

static void solids(void)
{
    XY box[] = {{0,0},{2,0},{2,1.5},{0,1.5}};
    XY concave[] = {{0,0},{2,0},{2,1},{1,1},{1,2},{0,2}};
    XY rz[] = {{1,0},{1,2}};
    assert(zcad_extrude_profile(box,4,0.5,&mesh) && mesh.count == 12);
    closed(1.5);
    assert(zcad_extrude_profile(concave,6,2,&mesh));
    closed(6);
    double area = 32*sin(2*acos(-1.0)/64);
    assert(zcad_revolve_profile(rz,2,64,&mesh) && mesh.count == 256);
    closed(2*area);
    rz[1].x = 2;
    assert(zcad_revolve_profile(rz,2,64,&mesh));
    closed(2*area*7/3);
    assert(!zcad_revolve_profile(rz,2,SIZE_MAX,&mesh));
    assert(!memcmp(&mesh,&empty,sizeof mesh));
    assert(!zcad_revolve_profile(rz,2,1025,&mesh));
    assert(!zcad_revolve_profile(rz,2,2,&mesh));
    rz[1].y = 0;
    assert(!zcad_revolve_profile(rz,2,3,&mesh));
    rz[1].y = INFINITY;
    assert(!zcad_revolve_profile(rz,2,3,&mesh));
}

static void invalid(void)
{
    XY bow[] = {{0,0},{3,2},{0,2},{1,0}};
    XY cw[] = {{0,0},{0,1},{1,0}};
    XY line[] = {{0,0},{1,1},{2,2}};
    assert(!zcad_extrude_profile(bow,4,1,&mesh));
    assert(!zcad_extrude_profile(cw,3,1,&mesh));
    assert(!zcad_extrude_profile(line,3,1,&mesh));
    assert(!zcad_extrude_profile(line,SIZE_MAX,1,&mesh));
    line[2].x = 0;
    assert(zcad_extrude_profile(line,3,1,&mesh));
    assert(!zcad_extrude_profile(line,3,INFINITY,&mesh));
    assert(!memcmp(&mesh,&empty,sizeof mesh));
    line[2].x = NAN;
    assert(!zcad_extrude_profile(line,3,1,&mesh));
}

static void mate(void)
{
    struct zcad_face a = {{1,2,3},{2,3,6}}, b = {{3,4,5},{0,0,-2}};
    struct zcad_transform t;
    assert(zcad_mate_coaxial_planar(a,b,&t));
    double axis[] = {2,3,6};
    for (size_t i = 0; i < 3; ++i) {
        double *r = t.rot+3*i;
        assert(fabs(-r[2]-axis[i]/7) < 1e-12);
        assert(fabs(3*r[0]+4*r[1]+5*r[2]+t.trans[i]-(i+1)) < 1e-12);
        double *s = t.rot+3*((i+1)%3);
        double *u = t.rot+3*((i+2)%3);
        assert(fabs(r[0]*s[1]-r[1]*s[0]-u[2]) < 1e-12);
    }
    b.axis.z = 0;
    assert(!zcad_mate_coaxial_planar(a,b,&t));
    for (size_t i = 0; i < 9; ++i)
        assert(!t.rot[i] && !t.trans[i%3]);
}

int main(void)
{
    parameters();
    sketches();
    circle();
    solids();
    invalid();
    mate();
    puts("zcad tests passed");
    return 0;
}
