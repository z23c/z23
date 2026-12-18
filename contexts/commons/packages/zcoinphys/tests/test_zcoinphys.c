/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcoinphys/zcoinphys.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <limits.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zcoin_world w;
static const double h = ZCOIN_HALF, r = ZCOIN_RADIUS, dt = 1. / 60;

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    assert(isfinite(value) && fabs(value) < 1e6);
    uint64_t bits = (uint64_t)(int64_t)round(value * 1e6);
    for (int i = 0; i < 8; i++) {
        digest = (digest ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static double square(zcoin_vec a) { return a.x * a.x + a.y * a.y + a.z * a.z; }
static void start(void) { assert(zcoin_init(&w, .5, .3)); }

static void coin(double x, double y, double z)
{
    zcoin_body a = {.center = {x, y, z}, .axis = {0, 0, 1}};
    assert(zcoin_add(&w, &a));
}

static void shelf(void)
{
    zcoin_fixture b = {.center = {-.15, 0, -.01}, .extent = {.15, .15, .01}};
    assert(zcoin_attach(&w, &b));
}

static void stack(void)
{
    start();
    assert(zcoin_attach(&w, &(zcoin_fixture){.normal = {0, 0, 1}}));
    for (int i = 0; i < 8; i++)
        coin(0, 0, h * (2 * i + 1));
    double worst = 0;
    for (int k = 0; k < 180; k++) {
        assert(zcoin_step(&w, dt));
        double top = 0, energy = 0;
        for (int i = 0; i < 8; i++) {
            zcoin_body a = w.coin[i];
            double span = h * fabs(a.axis.z) + r * hypot(a.axis.x, a.axis.y);
            worst = fmax(worst, top + span - a.center.z);
            assert(fabs(a.center.z - (2 * i + 1) * h) < .0002);
            energy += .5 * (square(a.velocity) + r * r * square(a.spin));
            top = a.center.z + span;
        }
        if (k >= 60) assert(energy < 1e-12);
    }
    assert(worst < .0002);
    assert(w.pairs == 8);
    for (int i = 0; i < 8; i++) {
        assert(w.coin[i].quiet >= .35);
        assert(w.cache[w.bank][i].count == 4);
        record(w.coin[i].center.z);
    }
    record(worst);
    w.coin[7].velocity.x = .02;
    assert(zcoin_step(&w, dt));
    for (int i = 0; i < 8; i++)
        assert(w.coin[i].quiet < .35);
}

static void ride(double accel, bool stick)
{
    start();
    shelf();
    coin(-.1, 0, h);
    w.fixture[0].acceleration.x = accel;
    for (int i = 1; i <= 10; i++) {
        assert(zcoin_step(&w, dt));
        double slip = w.coin[0].center.x - w.fixture[0].center.x - .05;
        double speed = w.coin[0].velocity.x;
        if (stick) {
            assert(fabs(slip) < 1e-8);
            assert(fabs(speed - accel * i * dt) < 1e-7);
        } else {
            assert(slip < 0);
            assert(fabs(speed - .3 * 9.81 * i * dt) < 1e-5);
        }
        record(speed);
        record(slip);
    }
}

static void lip(double dx)
{
    start();
    shelf();
    coin(dx, 0, h);
    double lowest = 1;
    for (int i = 0; i < 15; i++) {
        assert(zcoin_step(&w, dt));
        lowest = fmin(lowest, w.coin[0].axis.z);
    }
    if (dx > 0) {
        assert(lowest < .5);
        assert(w.coin[0].center.z < -.05);
    } else {
        assert(lowest > .99999);
        assert(fabs(w.coin[0].center.z - h) < 1e-6);
    }
    record(lowest);
    record(w.coin[0].center.z);
}

static void cascade(void)
{
    start();
    shelf();
    zcoin_fixture bar = {.center = {-.201, 0, .005}, .extent = {.01, .11, .005}};
    assert(zcoin_attach(&w, &bar));
    for (int i = -1; i <= 1; i += 2) {
        zcoin_fixture rail = {.center = {-.15, i * .103, 0}, .extent = {.15, .005, .012}};
        assert(zcoin_attach(&w, &rail));
    }
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++)
            coin(-.011 - 2 * r * i, (j - 3.5) * .0245, h);
    int drops = 0;
    for (int k = 0; k < 30; k++) {
        w.fixture[1].velocity.x = k < 15 ? .12 : -.12;
        assert(zcoin_step(&w, dt));
        int fallen = 0;
        for (int i = 0; i < 64; i++) {
            zcoin_body a = w.coin[i];
            assert(square(a.center) < 2 && square(a.velocity) < 25);
            assert(square(a.spin) < 1e6 && fabs(square(a.axis) - 1) < 1e-10);
            if (a.center.z < -.012) fallen++;
            if (k == 2) assert(a.center.z > h - .0002);
            if (i >= 56) assert(a.center.x > w.fixture[1].center.x + .0215);
        }
        assert(fallen >= drops);
        drops = fallen;
        record(drops);
    }
    assert(drops == 8);
    assert(w.coin[63].center.x > -.155);
    for (int i = 0; i < 64; i++)
        record(w.coin[i].center.x);
}

static void skew(void)
{
    start();
    coin(0, 0, h);
    zcoin_body a = {.center = {0, 0, 2 * h + r}, .axis = {1, 0, 0}};
    assert(zcoin_add(&w, &a));
    assert(zcoin_step(&w, .001));
    assert(w.pairs == 1 && w.cache[w.bank][0].count == 2);
    assert(w.cache[w.bank][0].normal.z > .999999);
    w.coin[1].center.z += .0001;
    assert(zcoin_step(&w, .001) && w.pairs == 0);
    start();
    zcoin_fixture rail = {.extent = {.02, .02, .02}};
    assert(zcoin_attach(&w, &rail));
    coin(.029, .029, 0);
    assert(zcoin_step(&w, .001) && w.pairs == 0);
    w.coin[0].center.x = .027;
    assert(zcoin_step(&w, .001) && w.pairs == 1);
    assert(w.cache[w.bank][0].normal.y > .7);
}

static void rollback(void)
{
    start();
    coin(9999.995, 0, h);
    w.coin[0].velocity.x = 1;
    assert(!zcoin_step(&w, dt));
    assert(w.coin[0].center.x == 9999.995 && w.interval == 0);
    start();
    coin(0, 0, h);
    zcoin_fixture floor = {.normal = {0, 0, 1}};
    assert(zcoin_attach(&w, &floor));
    for (int i = 0; i < 30; i++)
        assert(zcoin_step(&w, dt));
    assert(w.coin[0].quiet >= .35);
    floor.center.z = .001;
    assert(zcoin_attach(&w, &floor));
    assert(zcoin_step(&w, dt));
    assert(w.coin[0].center.z > h + .0005);
}

static void guards(void)
{
    assert(!zcoin_init(NULL, .5, .3));
    assert(!zcoin_init(&w, NAN, .3));
    assert(!zcoin_init(&w, .2, .4));
    start();
    assert(!zcoin_step(NULL, dt) && !zcoin_step(&w, NAN));
    assert(!zcoin_step(&w, DBL_MAX) && !zcoin_step(&w, 0));
    assert(!zcoin_add(&w, NULL) && !zcoin_attach(&w, NULL));
    coin(0, 0, h);
    shelf();
    assert(!zcoin_add(&w, &w.coin[0]));
    assert(!zcoin_attach(&w, &w.fixture[0]));
    w.coin[0].center.x = NAN;
    assert(!zcoin_step(&w, dt));
    w.coin[0].center.x = DBL_MAX;
    assert(!zcoin_step(&w, dt));
    w.count = INT_MAX;
    assert(!zcoin_attach(&w, &(zcoin_fixture){.normal = {0, 0, 1}}));
    assert(!zcoin_step(&w, dt));
    start();
    for (int i = 0; i < 256; i++)
        coin(.025 * (i % 16), .025 * (i / 16), h);
    zcoin_body a = {.axis = {0, 0, 1}};
    assert(!zcoin_add(&w, &a));
    assert(zcoin_step(&w, dt));
    assert(w.pairs == 0);
    w.pairs = INT_MAX;
    assert(!zcoin_step(&w, dt));
}

static void impact(void)
{
    start();
    zcoin_fixture bar = {.center = {-.02, 0, 0}, .extent = {.001, .05, .03}, .velocity = {2, 0, 0}};
    assert(zcoin_attach(&w, &bar));
    coin(0, 0, h);
    coin(.025, 0, h);
    assert(zcoin_step(&w, dt));
    assert(w.coin[0].center.x > w.fixture[0].center.x + r);
    assert(w.coin[1].center.x > w.coin[0].center.x + .023);
    assert(w.coin[1].velocity.x > 1.99);
}

static void capacity(void)
{
    start();
    for (int i = 0; i < 66; i++)
        coin(0, 0, h);
    assert(!zcoin_step(&w, dt));
    assert(w.pairs == 0 && w.coin[0].center.z == h);
    start();
    zcoin_fixture plane = {.normal = {0, 0, 1}};
    for (int i = 0; i < ZCOIN_FIXTURES; i++)
        assert(zcoin_attach(&w, &plane));
    assert(!zcoin_attach(&w, &plane));
    w.fixture[0].velocity.x = NAN;
    assert(!zcoin_step(&w, dt));
}
int main(void)
{
    guards();
    capacity();
    impact();
    rollback();
    stack();
    ride(2, true);
    ride(8, false);
    lip(-.06 * r);
    lip(.06 * r);
    skew();
    cascade();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
