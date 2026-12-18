/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zphysics/zphysics.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>

typedef zphysics_vec3 Vec;
typedef zphysics_body Body;

static const Body ball = {.motion=ZPHYSICS_DYNAMIC, .radius=1, .inv_mass=1};
static const Body box = {.shape=ZPHYSICS_AABB, .half_extents={1,1,1}};
static const Body capsule = {.shape=ZPHYSICS_CAPSULE, .radius=1, .half_height=2};
static const zphysics_settings step = {.dt=0.125, .iterations=4, .baumgarte=1};

static void near(double a, double b)
{
    assert(fabs(a-b) < 1e-9);
}

static void contacts(void)
{
    zphysics_contact c;
    Body b = ball;
    assert(zphysics_collide_pair(&ball,&b,&c));
    near(c.normal.x,1);
    near(c.penetration,2);
    b.position.x = 1.5;
    assert(zphysics_collide_pair(&ball,&b,&c));
    near(c.point.x,0.75);
    near(c.penetration,0.5);
    assert(zphysics_collide_pair(&b,&box,&c));
    near(c.normal.x,-1);
    near(c.point.x,1);
    b.position.y = 1.5;
    assert(zphysics_collide_pair(&box,&b,&c));
    near(c.penetration,1-sqrt(0.5));
    near(c.normal.y,sqrt(0.5));
    b.position = (Vec){0,0,-0.75};
    assert(zphysics_collide_pair(&box,&b,&c));
    near(c.penetration,1.25);
    near(c.normal.z,-1);
    b = box;
    b.position.y = 2;
    assert(zphysics_collide_pair(&box,&b,&c));
    near(c.point.y,1);
    near(c.penetration,0);
    b.position.y = 2.01;
    assert(!zphysics_collide_pair(&box,&b,&c));
}

static void capsules(void)
{
    Body b = ball;
    zphysics_contact c;
    b.position = (Vec){0,1,1.5};
    assert(zphysics_collide_pair(&capsule,&b,&c));
    near(c.normal.z,1);
    near(c.point.y,1);
    b.position = (Vec){0,3.5,0};
    assert(zphysics_collide_pair(&b,&capsule,&c));
    near(c.normal.y,-1);
    near(c.penetration,0.5);
    b.position.y = 5;
    assert(!zphysics_collide_pair(&capsule,&b,&c));
    assert(!zphysics_collide_pair(&capsule,&box,&c));
}

static void rays(void)
{
    Body bodies[] = {box,ball,capsule};
    bodies[0].position.x = 4;
    Vec start = {-4,0,0}, right = {2,0,0};
    zphysics_hit hit;
    assert(zphysics_raycast(bodies,3,start,right,3,&hit));
    assert(hit.index == 1);
    near(hit.point.x,-1);
    near(hit.distance,3);
    assert(!zphysics_raycast(bodies,3,start,right,2.99,&hit));
    assert(!zphysics_raycast(bodies,3,start,(Vec){0},9,&hit));
    assert(zphysics_raycast(bodies,1,start,right,8,&hit));
    near(hit.distance,7);
    near(hit.normal.x,-1);
    start.y = 1.5;
    assert(!zphysics_raycast(bodies,1,start,right,10,&hit));
    assert(zphysics_raycast(bodies,3,start,right,10,&hit));
    assert(hit.index == 2);
    near(hit.distance,3);
    assert(zphysics_raycast(&capsule,1,(Vec){0,6,0},(Vec){0,-1,0},9,&hit));
    near(hit.distance,3);
    near(hit.normal.y,1);
    assert(zphysics_raycast(&capsule,1,(Vec){0},right,0,&hit));
    near(hit.distance,0);
    assert(zphysics_raycast(&ball,1,(Vec){-2,1,0},right,4,&hit));
    near(hit.distance,2);
}

static void impulses(void)
{
    Body b[] = {ball,ball};
    b[0].velocity.x = 2;
    b[1].position.x = 2;
    b[1].sleeping = true;
    b[0].restitution = b[1].restitution = 1;
    zphysics_step(b,2,NULL,0,step);
    near(b[0].velocity.x,0);
    near(b[1].velocity.x,2);
    near(b[1].position.x-b[0].position.x,2);
    assert(!b[1].sleeping);
    b[0] = box;
    b[1] = ball;
    b[1].position.y = 2;
    b[1].velocity = (Vec){2,-4,0};
    b[0].friction = b[1].friction = 0.25;
    zphysics_step(b,2,NULL,0,step);
    near(b[0].position.y,0);
    near(b[1].velocity.x,1);
    near(b[1].velocity.y,0);
    near(b[1].position.y,2);
}

static void dynamics(void)
{
    Body b[] = {ball,ball};
    b[1].position.x = 6;
    b[1].sleeping = true;
    zphysics_settings s = step;
    s.gravity.y = -8;
    s.damping = 8;
    zphysics_step(b,2,NULL,0,s);
    near(b[0].velocity.y,-0.5);
    near(b[0].position.y,-0.0625);
    near(b[1].position.y,0);
    b[0] = ball;
    b[1].inv_mass = 2;
    zphysics_constraint links[] = {{0,1,3},{0,2,1},{1,1,1}};
    zphysics_step(b,2,links,3,step);
    near(b[0].position.x,1);
    near(b[1].position.x,4);
    b[0].velocity.x = 3;
    zphysics_step(b,2,links,3,step);
    near(b[0].velocity.x,2);
    near(b[1].velocity.x,2);
    near(b[1].position.x-b[0].position.x,3);
}

#include <string.h>
#include <time.h>

static double sample(uint32_t *state)
{
    *state = *state*1664525u+1013904223u;
    return *state/4294967296.0;
}

static bool intersects(struct zphys_bounds a, struct zphys_bounds b)
{
    for (int k = 0; k < 3; ++k)
        if (a.min[k] > b.max[k] || b.min[k] > a.max[k])
            return false;
    return true;
}

static void sweep_test(void)
{
    enum { n = 1000 };
    struct zphys_bounds bounds[n];
    uint32_t order[n], state = 493;
    struct zphys_pair pairs[n];
    struct zphys_broadphase bp = {bounds,order,n,pairs,n,0,0};
    static bool seen[n][n];
    for (int scene = 0; scene < 4; ++scene) {
        for (int i = 0; i < n; ++i)
            for (int k = 0; k < 3; ++k) {
                bounds[i].min[k] = 50*sample(&state);
                bounds[i].max[k] = bounds[i].min[k]+2*sample(&state);
            }
        bounds[0] = bounds[1];
        bounds[0].min[0] = bounds[1].max[0];
        memset(seen,0,sizeof seen);
        assert(zphys_sweep(&bp,n));
        assert(bp.checks < 49950);
        for (size_t p = 0; p < bp.count; ++p) {
            struct zphys_pair pair = pairs[p];
            assert(pair.a < pair.b && pair.b < n);
            assert(!seen[pair.a][pair.b]);
            seen[pair.a][pair.b] = true;
        }
        for (int i = 0; i < n; ++i)
            for (int j = i+1; j < n; ++j)
                assert(seen[i][j] == intersects(bounds[i],bounds[j]));
    }
    clock_t start = clock();
    for (int i = 0; i < 100; ++i)
        assert(zphys_sweep(&bp,n));
    double ms = (clock()-start)*10.0/CLOCKS_PER_SEC;
    assert(ms < 1.5);
    bp.pair_capacity = 0;
    assert(!zphys_sweep(&bp,n) && !bp.count);
    bounds[1].max[2] = NAN;
    assert(!zphys_sweep(&bp,n));
}

typedef struct zphys_body6 Rigid;

static void tumble(void)
{
    Rigid b = {.inv_mass=0.5, .quat={1}};
    zphys_body6_set_sphere_inertia(&b,2);
    near(b.inv_inertia_local[1],0.3125);
    zphys_body6_set_capsule_inertia(&b,2,0);
    near(b.inv_inertia_local[0],0.3125);
    zphys_body6_set_capsule_inertia(&b,1,1);
    near(b.inv_inertia_local[1],0.5/0.46);
    near(b.inv_inertia_local[0],0.5/1.21);
    zphys_body6_set_box_inertia(&b,1,2,3);
    double p[] = {1,0,0}, j[] = {0,2,-3};
    zphys_body6_impulse(&b,p,j);
    near(b.vel[2],-1.5);
    near(b.omega[1],0.45);
    near(b.omega[2],0.6);
    for (int i = 0; i < 2000; ++i)
        zphys_body6_integrate(&b,0.001);
    double norm = 0, inv[3][3];
    for (int i = 0; i < 4; ++i)
        norm += b.quat[i]*b.quat[i];
    assert(fabs(norm-1) < 1e-12);
    zphys_body6_inverse_inertia(&b,inv);
    for (int i = 0; i < 3; ++i)
        assert(fabs(b.omega[i]-3*inv[i][1]-2*inv[i][2]) < 1e-10);
}

static void check_contacts(const struct zphys_world *w)
{
    for (size_t i = 0; i < w->cache.count; ++i) {
        const struct zphys_manifold *m = &w->cache.current[i];
        assert(m->count == 4);
        for (unsigned j = 0; j < m->count; ++j) {
            const struct zphys_point *p = &m->points[j];
            assert(isfinite(p->jn) && p->jn >= 0);
            assert(hypot(p->jt1,p->jt2) <= 0.6*p->jn+1e-12);
        }
    }
    for (size_t i = 0; i < w->count; ++i) {
        const Rigid *b = &w->bodies[i];
        for (int k = 0; k < 3; ++k) {
            assert(isfinite(b->vel[k]) && isfinite(b->omega[k]));
            assert(isfinite(b->pos[k]) && isfinite(b->quat[k]));
        }
        assert(isfinite(b->quat[3]));
    }
}

static double residual(bool warm)
{
    Rigid b[3] = {0};
    struct zphys_node nodes[3];
    struct zphys_bounds bounds[3];
    uint32_t order[3];
    struct zphys_pair pairs[2];
    struct zphys_manifold old[2], next[2];
    struct zphys_world w = {
        .bodies=b, .count=3, .nodes=nodes, .broadphase={bounds,order,3,pairs,2,0,0},
        .cache={old,next,2,0}
    };
    zphysics_settings s = {.dt=0.01, .iterations=20, .gravity={0,-10,0}};
    for (int i = 0; i < 3; ++i) {
        b[i].inv_mass = i ? 1 : 0;
        b[i].pos[1] = 0.999*i;
        b[i].quat[0] = 1;
        zphys_body6_set_sphere_inertia(&b[i],0.5);
    }
    assert(zphys_step6(&w,s));
    if (!warm)
        w.cache.count = 0;
    s.iterations = 1;
    assert(zphys_step6(&w,s));
    return fabs(b[1].vel[1])+fabs(b[2].vel[1]);
}

static void replay(Rigid b[9])
{
    struct zphys_node nodes[9];
    struct zphys_bounds bounds[9];
    uint32_t order[9];
    struct zphys_pair pairs[16];
    struct zphys_manifold old[16], next[16];
    struct zphys_world w = {
        .bodies=b, .count=9, .nodes=nodes, .broadphase={bounds,order,9,pairs,16,0,0},
        .cache={old,next,16,0}, .slop=0.001, .sleep_delay=0.5,
        .linear_energy=0.0001, .angular_energy=0.0001
    };
    zphysics_settings s = {.dt=1.0/120, .iterations=5, .gravity={0,-9.81,0},
                            .baumgarte=0.15, .damping=0.1};
    b[0].is_static = true;
    b[0].quat[0] = 1;
    b[0].pos[1] = -0.5;
    zphys_body6_set_box_inertia(b,20,0.5,20);
    for (int i = 1; i < 9; ++i) {
        b[i] = (Rigid){.inv_mass=1, .quat={1}, .friction=0.6};
        b[i].pos[0] = i > 5 ? 7 : 0;
        b[i].pos[1] = (i > 5 ? i-5 : i)-0.5+0.01;
        zphys_body6_set_box_inertia(&b[i],0.5,0.5,0.5);
    }
    w.cache.capacity = 0;
    assert(!zphys_step6(&w,s) && b[1].vel[1] == 0);
    w.cache.capacity = 16;
    for (int t = 0; t < 1200; ++t) {
        assert(zphys_step6(&w,s));
        check_contacts(&w);
    }
    assert(w.cache.count == 8);
    for (int i = 1; i < 9; ++i) {
        assert(b[i].sleeping);
        assert(fabs(b[i].pos[1]-((i > 5 ? i-5 : i)-0.5)) < 0.03);
    }
    assert(b[1].island_id == b[5].island_id && b[1].island_id != b[6].island_id);
    zphys_body6_impulse(&b[5],b[5].pos,(double[]){1,-1,0});
    assert(zphys_step6(&w,s));
    for (int i = 1; i < 9; ++i)
        assert(b[i].sleeping == (i > 5));
    zphys_body6_wake(&w,7);
    assert(!b[6].sleeping && !b[7].sleeping && !b[8].sleeping);
}

static void grid_test(void)
{
    static Body b[8193];
    for (int i = 0; i < 8193; ++i) {
        b[i] = ball;
        b[i].position.x = 10*i-5000;
    }
    b[8192].position.x = -4998;
    b[0].velocity.x = 2;
    b[8192].restitution = b[0].restitution = 1;
    zphysics_step(b,8193,NULL,0,step);
    near(b[8192].velocity.x,2);
    near(b[0].velocity.x,0);
    b[0] = ball;
    b[0].position.x = 1.9;
    b[1] = ball;
    b[1].motion = ZPHYSICS_STATIC;
    b[1].position.x = 1.0;
    b[2] = ball;
    b[2].position.x = 4.5;
    zphysics_settings single = step;
    single.iterations = 1;
    zphysics_step(b,33,NULL,0,single);
    near(b[2].position.x,4.75);
    near(b[0].velocity.x,0);
}

int main(void)
{
    contacts();
    capsules();
    rays();
    impulses();
    dynamics();
    grid_test();
    sweep_test();
    tumble();
    assert(residual(true) < 0.001*residual(false));
    Rigid a[9] = {0}, b[9] = {0};
    replay(a);
    replay(b);
    assert(memcmp(a,b,sizeof a) == 0);
    puts("zphysics tests passed");
    return 0;
}
