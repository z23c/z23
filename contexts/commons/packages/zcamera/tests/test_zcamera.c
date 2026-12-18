/* SPDX-License-Identifier: Apache-2.0 */
#include "zcamera/zcamera.h"

#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const struct zcam_vec3 origin = {0}, up = {0,1,0};
static uint64_t digest = UINT64_C(14695981039346656037);

static void sample(float value)
{
    uint32_t bits = (uint32_t)llround((double)value * 100000);
    for (int i = 0; i < 4; ++i) {
        digest = (digest ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static double row(const struct zcam_mat4 *m, int i, struct zcam_vec3 p)
{
    return (double)m->m[i]*p.x + (double)m->m[i+4]*p.y
         + (double)m->m[i+8]*p.z + m->m[i+12];
}

static void check_points(const struct zcam_mat4 *m)
{
    const struct zcam_vec3 points[] = {
        {0,0,-2}, {-6,0,-2}, {6,0,-2}, {0,-3,-2}, {0,3,-2},
        {0,0,-0.5f}, {0,0,-12}, {0,0,2}
    };
    struct zcam_frustum f;
    assert(zcam_frustum_from_vp(m, &f));
    for (int i = 0; i < 6; ++i) {
        struct zcam_plane p = f.planes[i];
        assert(fabs(p.nx*p.nx + p.ny*p.ny + p.nz*p.nz - 1) < 1e-6);
        sample(p.d);
    }
    for (int i = 0; i < 8; ++i) {
        struct zcam_vec3 p = points[i];
        double w = row(m, 3, p);
        bool inside = true;
        for (int j = 0; j < 3; ++j)
            if (fabs(row(m,j,p)) > w) inside = false;
        assert(inside == (i == 0));
        bool seen;
        assert(zcam_frustum_test_sphere(&f,p,0,&seen));
        assert(seen == inside);
        assert(zcam_frustum_test_aabb(&f,p,p,&seen));
        assert(seen == inside);
    }
}

static void projections(void)
{
    struct zcam_mat4 m;
    assert(zcam_perspective(1.57079633f,2,1,9,&m));
    assert(fabs(m.m[0]-0.5) < 1e-6 && fabs(m.m[5]-1) < 1e-6);
    assert(m.m[11] == -1 && m.m[15] == 0);
    check_points(&m);
    assert(zcam_ortho(-4,4,-2,2,1,9,&m));
    check_points(&m);
    assert(zcam_ortho(2,6,-3,5,-2,6,&m));
    struct zcam_vec3 corner = {2,5,2};
    assert(row(&m,0,corner) == -1 && row(&m,1,corner) == 1);
    assert(row(&m,2,corner) == -1);
    struct zcam_vec3 eye = {3,2,1}, target = {1,2,1};
    assert(zcam_look_at(eye,target,up,&m));
    for (int i = 0; i < 3; ++i) assert(row(&m,i,eye) == 0);
    assert(row(&m,2,target) == -2);
    assert(row(&m,0,(struct zcam_vec3){3,2,2}) == -1);
    assert(row(&m,1,(struct zcam_vec3){3,3,1}) == 1);
}

static void contact(void)
{
    struct zcam_mat4 m;
    struct zcam_frustum f;
    assert(zcam_ortho(-1,1,-1,1,-1,1,&m));
    assert(zcam_frustum_from_vp(&m,&f));
    for (int i = 0; i < 6; ++i) {
        struct zcam_plane p = f.planes[i];
        struct zcam_vec3 c = {-2*p.nx,-2*p.ny,-2*p.nz};
        bool seen;
        assert(zcam_frustum_test_sphere(&f,c,1,&seen) && seen);
        assert(zcam_frustum_test_sphere(&f,c,0.999f,&seen) && !seen);
        struct zcam_vec3 lo = {c.x-1,c.y-1,c.z-1}, hi = {c.x+1,c.y+1,c.z+1};
        assert(zcam_frustum_test_aabb(&f,lo,hi,&seen) && seen);
        lo = (struct zcam_vec3){c.x-0.9f,c.y-0.9f,c.z-0.9f};
        hi = (struct zcam_vec3){c.x+0.9f,c.y+0.9f,c.z+0.9f};
        assert(zcam_frustum_test_aabb(&f,lo,hi,&seen) && !seen);
    }
    f.planes[0] = (struct zcam_plane){0.6f,0.8f,0,0};
    bool seen;
    assert(zcam_frustum_test_sphere(&f,(struct zcam_vec3){-3,-4,0},5,&seen));
    assert(seen);
}

static void zero_matrix(struct zcam_mat4 m)
{
    for (int i = 0; i < 16; ++i) assert(m.m[i] == 0);
}

static void bad_matrices(void)
{
    struct zcam_mat4 m = {{1}};
    assert(!zcam_perspective(NAN,1,1,2,&m));
    zero_matrix(m);
    assert(!zcam_perspective(0,1,1,2,&m));
    assert(!zcam_perspective(3.142f,1,1,2,&m));
    assert(!zcam_perspective(1,0,1,2,&m));
    assert(!zcam_perspective(1,1,0,2,&m));
    assert(!zcam_perspective(1,1,2,2,&m));
    assert(!zcam_perspective(FLT_TRUE_MIN,1,1,2,&m));
    assert(!zcam_ortho(1,1,0,1,0,1,&m));
    assert(!zcam_ortho(0,1,0,INFINITY,0,1,&m));
    assert(!zcam_look_at(up,up,up,&m));
    assert(!zcam_look_at(origin,up,up,&m));
    assert(!zcam_look_at(origin,(struct zcam_vec3){NAN,0,1},up,&m));
    zero_matrix(m);
}

static void bad_bounds(void)
{
    struct zcam_mat4 m = {{0}};
    struct zcam_frustum f;
    assert(!zcam_frustum_from_vp(&m,&f));
    bool seen = true;
    assert(!zcam_frustum_test_sphere(&f,origin,1,&seen) && !seen);
    assert(zcam_ortho(-1,1,-1,1,0,1,&m));
    assert(zcam_frustum_from_vp(&m,&f));
    assert(!zcam_frustum_test_sphere(&f,origin,-1,&seen));
    assert(!zcam_frustum_test_sphere(&f,origin,NAN,&seen));
    assert(!zcam_frustum_test_aabb(&f,up,origin,&seen));
    f.planes[5].d = NAN;
    assert(!zcam_frustum_test_aabb(&f,up,up,&seen));
    m.m[14] = NAN;
    assert(!zcam_frustum_from_vp(&m,&f));
    for (int i = 0; i < 6; ++i) assert(f.planes[i].d == 0);
}

static const struct zcam_rig initial = {
    .up = {0,1,0}, .fov_y_rad = 1, .aspect = 1, .near_z = 1, .far_z = 10,
    .damping_hz = 1, .trauma = 1, .shake_seed = 42
};

static void follow(void)
{
    struct zcam_rig a = initial, b = a;
    struct zcam_vec3 goal = {5,-2,3}, x, y;
    for (int i = 1; i <= 256; ++i) {
        float prev = a.pos.x;
        assert(zcam_rig_step(&a,goal,up,0.015625f,&x));
        assert(zcam_rig_step(&b,goal,up,0.015625f,&y));
        assert(x.x == y.x && x.y == y.y && x.z == y.z);
        assert(a.pos.x >= prev && a.pos.x <= goal.x);
        double t = i / 64.0;
        double u = 6.283185307179586 * t;
        assert(fabs(a.pos.x - 5*(1-(1+u)*exp(-u))) < 3e-6);
        assert(a.trauma == pow(fmax(0,1-t),2));
        if (i == 1) assert(x.x != a.pos.x);
        if (i >= 64) assert(x.x == a.pos.x);
        sample(x.x);
        sample(x.y);
        sample(x.z);
    }
    assert(a.target.y == 1 && fabs(a.vel.x) < 1e-5);
}

static void rig_edges(void)
{
    struct zcam_rig a = initial;
    a.pos.x = 1;
    struct zcam_vec3 goal = {1e30f,0,0}, x;
    assert(zcam_rig_step(&a,goal,origin,0,&x));
    assert(x.x == 1 && a.shake_seed == 42);
    assert(!zcam_rig_step(&a,goal,up,NAN,&x));
    assert(x.x == 0 && x.y == 0 && x.z == 0);
    assert(a.pos.x == 1 && a.shake_seed == 42);
    assert(zcam_rig_step(&a,goal,origin,1e-30f,&x));
    assert(a.pos.x == 1);
    a.trauma = NAN;
    assert(!zcam_rig_step(&a,goal,up,1,&x));
}

static struct zcam_spring run_spring(int hz)
{
    struct zcam_spring s = {0};
    for (int i = 0; i < hz; ++i) {
        double prev = s.position;
        assert(zcam_spring_step(&s,4,7,1.0/hz));
        assert(s.position >= prev && s.position <= 4);
    }
    assert(fabs(s.position-4*(1-8*exp(-7))) < 1e-12);
    return s;
}

static void springs(void)
{
    struct zcam_spring a = run_spring(60), b = run_spring(240);
    assert(fabs(a.position-b.position) < 1e-12);
    assert(fabs(a.velocity-b.velocity) < 1e-12);
    assert(zcam_spring_step(&a,-1,7,DBL_MAX));
    assert(a.position == -1 && a.velocity == 0);
    assert(!zcam_spring_step(&a,NAN,7,1));
    assert(!zcam_spring_step(&a,1,7,INFINITY));
    assert(!zcam_spring_step(&a,1,7,NAN));
    a = (struct zcam_spring){0,100};
    assert(zcam_spring_step(&a,1,1,1));
    assert(a.position == 1 && a.velocity == 0);
}

static void boom(void)
{
    struct zcam_spring arm = {4,0};
    struct zcam_vec3 end = {0,0,4}, eye;
    struct zcam_aabb walls[] = {{{-1,-1,3},{1,1,3.1f}},{{-1,-1,2},{1,1,2.1f}}};
    assert(zcam_boom_step(&arm,origin,end,walls,2,.2,7,.01,&eye));
    assert(2-eye.z >= .2 && eye.z > 1.79999);
    double last = arm.position;
    assert(zcam_boom_step(&arm,origin,end,NULL,0,.2,7,.01,&eye));
    assert(arm.position > last && arm.position < 4 && arm.velocity > 0);
    struct zcam_aabb miss = {{.19f,.19f,2},{1,1,3}};
    arm = (struct zcam_spring){4,0};
    assert(zcam_boom_step(&arm,origin,end,&miss,1,.2,7,.01,&eye));
    assert(eye.z == 4);
    miss.min = (struct zcam_vec3){.1f,.1f,2};
    assert(zcam_boom_step(&arm,origin,end,&miss,1,.2,7,.01,&eye));
    assert(fabs(eye.z-(2-sqrt(.02))) < 2e-6);
    miss.min = origin;
    assert(!zcam_boom_step(&arm,origin,end,&miss,1,.2,7,.01,&eye));
    end.x = INFINITY;
    assert(!zcam_boom_step(&arm,origin,end,NULL,0,.2,7,.01,&eye));
}

static void coarse_grid(void)
{
    struct zcam_vec3 pivot = {100000000,0,0}, end = {100000016,0,0}, eye;
    struct zcam_spring arm = {16,0};
    struct zcam_aabb box = {{100000008,-1,-1},{100000016,1,1}};
    assert(zcam_boom_step(&arm,pivot,end,&box,1,1,7,.01,&eye));
    assert(eye.x == pivot.x);
    arm = (struct zcam_spring){2,0};
    assert(zcam_spring_step(&arm,0,DBL_MAX,1/DBL_MAX));
    assert(fabs(arm.position-4/exp(1)) < 1e-14);
    assert(isfinite(arm.velocity) && arm.velocity < 0);
}

static void orthogonal(const struct zcam_mat4 *m)
{
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j) {
            double dot = 0;
            for (int k = 0; k < 3; ++k) dot += (double)m->m[4*i+k]*m->m[4*j+k];
            assert(fabs(dot-(i == j)) < 1e-6);
        }
}

static void director(void)
{
    struct zcam_pose a, b, p;
    struct zcam_mat4 view;
    for (int i = 0; i < ZCAM_SHOT_COUNT; ++i) {
        assert(zcam_preset((enum zcam_shot)i,origin,.3,&a));
        assert(zcam_view(&a,NULL,&view));
        orthogonal(&view);
        for (int j = 0; j < 3; ++j) assert(fabs(row(&view,j,a.eye)) < 3e-6);
    }
    assert(zcam_orbit(origin,4,.6,-.7,1,&a));
    assert(zcam_view(&a,NULL,&view));
    assert(fabs(row(&view,2,origin)+4) < 1e-6);
    assert(zcam_preset(ZCAM_ARCADE_MACRO,origin,0,&b));
    assert(b.hidden == ZCAM_SUBJECT);
    assert(zcam_blend(&a,&b,.5,&p));
    assert(p.fov_y_rad == (a.fov_y_rad+b.fov_y_rad)/2);
    assert(zcam_view(&p,NULL,&view));
    orthogonal(&view);
    assert(!zcam_blend(&a,&b,NAN,&p));
    a.fov_y_rad = 0;
    assert(!zcam_view(&a,NULL,&view));
    assert(!zcam_orbit((struct zcam_vec3){NAN,0,0},4,0,0,1,&a));
}

static void depth(void)
{
    struct zcam_mat4 m;
    assert(!zcam_reverse_z(0,1,1,&m));
    assert(!zcam_reverse_z(1,INFINITY,1,&m));
    assert(zcam_reverse_z(1,2,.125f,&m));
    struct zcam_vec3 near = {0,0,-.125f};
    assert(row(&m,2,near)/row(&m,3,near) == 1);
    assert(m.m[10] == 0 && m.m[11] == -1 && m.m[15] == 0);
    assert(m.m[14]/INFINITY == 0);
    assert(zcam_digest(&m) == UINT64_C(0x35f76ceb2e8f22f2));
    printf("zcam_digest %016" PRIx64 "\n",zcam_digest(&m));
}

static void shake(void)
{
    struct zcam_shake s = {.seed=42};
    struct zcam_motion m;
    assert(zcam_add_trauma(&s,.75) && zcam_add_trauma(&s,.5));
    assert(s.trauma == 1);
    assert(!zcam_shake_step(&s,NAN,1,13,.2,.1,&m));
    for (int i = 0; i < 240; ++i) {
        double prev = s.trauma;
        assert(zcam_shake_step(&s,1.0/240,1,13,.2,.1,&m));
        assert(s.trauma < prev);
        double power = s.trauma*s.trauma;
        assert(hypot(hypot(m.offset[0],m.offset[1]),m.offset[2]) <= .2*power);
        assert(hypot(hypot(m.angles[0],m.angles[1]),m.angles[2]) <= .1*power);
        if (i == 0) assert(m.angles[2] != 0 && m.offset[0] != 0);
    }
    assert(s.trauma == 0);
}

int main(void)
{
    projections();
    contact();
    bad_matrices();
    bad_bounds();
    follow();
    rig_edges();
    springs();
    boom();
    coarse_grid();
    director();
    depth();
    shake();
    printf("zcamera FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
