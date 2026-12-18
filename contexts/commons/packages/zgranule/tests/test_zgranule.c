/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgranule/zgranule.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zg_world worlds[2], *w;
static uint64_t digest = UINT64_C(14695981039346656037);

static void sample(double value)
{
    uint64_t bits = (uint64_t)llround(value*1e8);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (bits & 255))*UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void reset_world(void)
{
    w = worlds;
    *w = (zg_world){
        .material = {1e5,4e4,1,0.5,0.35,0.1},
        .count = 1, .planes = 1,
        .grain = {{.position = {0,0,0.5}, .radius = 0.5, .mass = 1}},
        .plane = {{{0,0,1},0}}
    };
}

static void step(double dt)
{
    zg_world *out = w == worlds ? worlds+1 : worlds;
    assert(zg_step(w,out,dt));
    w = out;
}

static void elastic(void)
{
    reset_world();
    double expected = (4.0/3.0)*1e5*sqrt(0.5)*pow(0.01,1.5);
    assert(fabs(zg_hertz(1e5,0.5,0.01)-expected) < 1e-11);
    w->grain[0].position.z -= 0.01;
    step(1e-10);
    assert(fabs(w->grain[0].velocity.z/1e-10-expected) < 1e-11);
    sample(expected);
    reset_world();
    w->planes = 0;
    w->count = 2;
    w->grain[1] = w->grain[0];
    w->grain[0].position.x = -0.51;
    w->grain[1].position.x = 0.51;
    w->grain[0].velocity.x = 1;
    w->grain[1].velocity.x = -0.5;
    w->grain[1].mass = 1.5;
    for (int i = 0; i < 5000; ++i) step(2e-5);
    double a = w->grain[0].velocity.x, b = w->grain[1].velocity.x;
    assert(a < 0 && b > 0 && w->contacts == 0);
    assert(fabs(a+1.5*b-0.25) < 1e-12);
    assert(fabs(0.5*a*a+0.75*b*b-0.6875) < 1e-4);
    sample(a);
    sample(b);
}

static void bounce(void)
{
    reset_world();
    w->gravity.z = -9.81;
    w->material.restitution = 0.5;
    w->material.young = 1e7;
    w->grain[0].position.z += 1;
    for (int i = 0; i < 80000; ++i) {
        step(1e-5);
        if (w->grain[0].velocity.z > 0) break;
    }
    assert(w->grain[0].velocity.z > 0);
    for (int i = 0; i < 40000 && w->grain[0].velocity.z > 0; ++i) step(1e-5);
    double ratio = w->grain[0].position.z-0.5;
    assert(w->grain[0].velocity.z <= 0 && fabs(ratio/0.25-1) < 0.05);
    sample(ratio);
}

static void balanced(double slope)
{
    reset_world();
    double load = 9.81/hypot(1,slope);
    w->gravity = (zg_vec){slope*load,0,-load};
    w->grain[0].position.z -= pow(0.75*load/(1e5*sqrt(0.5)),2.0/3);
}

static void incline(void)
{
    balanced(0.45);
    w->material.rolling = 0.6;
    for (int i = 0; i < 5000; ++i) step(1e-4);
    assert(fabs(w->grain[0].position.x) < 1e-12);
    assert(fabs(w->grain[0].velocity.x) < 1e-12);
    balanced(0.65);
    w->material.rolling = 0.6;
    for (int i = 0; i < 5000; ++i) {
        double before = w->grain[0].velocity.x;
        step(1e-4);
        assert(w->grain[0].velocity.x > before);
    }
    double expected = 0.5*(0.65-0.35)*9.81/hypot(1,0.65);
    assert(fabs(w->grain[0].velocity.x-expected) < 0.01);
    sample(w->grain[0].velocity.x);
}

static void rolling(void)
{
    balanced(0);
    w->grain[0].velocity.x = 1;
    w->grain[0].spin.y = 2;
    for (int i = 0; i < 20000; ++i) {
        double v = w->grain[0].velocity.x, omega = w->grain[0].spin.y;
        step(1e-4);
        assert(fabs(w->grain[0].velocity.x) <= fabs(v)+1e-13);
        assert(fabs(w->grain[0].spin.y) <= fabs(omega)+1e-13);
    }
    assert(fabs(w->grain[0].velocity.x) < 1e-11);
    assert(fabs(w->grain[0].spin.y) < 1e-11);
    assert(fabs(w->grain[0].position.x-0.7/0.981) < 1e-6);
    sample(w->grain[0].position.x);
}

static void shear_and_spin(void)
{
    balanced(0);
    w->contacts = 1;
    w->history[0] = (zg_contact){0,ZG_GRAINS,{1e-5,0,0},false};
    step(1e-6);
    assert(w->grain[0].velocity.x < 0 && w->history[0].displacement.x > 0);
    reset_world();
    w->count = 2;
    w->planes = 0;
    w->grain[1] = w->grain[0];
    w->grain[1].position.x = 0.95;
    w->grain[1].spin.y = 1;
    w->grain[0].spin.y = -1;
    w->material.rolling = 100;
    step(1e-4);
    assert(fabs(w->grain[0].spin.y)+fabs(w->grain[1].spin.y) < 1e-12);
}

static void wall(void)
{
    reset_world();
    w->plane[0] = (zg_plane){{-1,0,0},-2};
    w->grain[0].position.x = 1.51;
    w->grain[0].velocity.y = 10;
    w->material.restitution = 0.8;
    step(1e-6);
    zg_vec v = w->grain[0].velocity;
    assert(v.x < 0 && v.y < 10 && v.z == 0);
    assert(fabs((10-v.y)/(-v.x)-w->material.kinetic) < 1e-9);
    assert(w->contacts == 1 && w->history[0].sliding);
    sample(v.x);
}

static void guards(void)
{
    reset_world();
    zg_world *out = worlds+1;
    assert(!zg_step(NULL,out,1) && !zg_step(w,NULL,1));
    assert(!zg_step(w,w,1) && !zg_step(w,out,NAN));
    assert(isnan(zg_hertz(DBL_MAX,1,1)));
    w->planes = ZG_PLANES+1;
    assert(!zg_step(w,out,1));
    reset_world();
    w->contacts = ZG_CONTACTS+1;
    assert(!zg_step(w,out,1));
    reset_world();
    w->count = ZG_GRAINS+1;
    assert(!zg_step(w,out,1));
    reset_world();
    w->material.restitution = NAN;
    assert(!zg_step(w,out,1));
    reset_world();
    w->grain[0].position.x = DBL_MAX;
    assert(!zg_step(w,out,1));
    w->grain[0].position.x = 3e9;
    assert(!zg_step(w,out,1));
    reset_world();
    w->count = 50;
    for (unsigned i = 1; i < w->count; ++i) {
        w->grain[i] = w->grain[0];
        w->grain[i].position.x = 0.01*i;
    }
    assert(!zg_step(w,out,1e-6));
    assert(out->contacts == ZG_CONTACTS);
}

int main(void)
{
    elastic();
    bounce();
    incline();
    rolling();
    shear_and_spin();
    wall();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
