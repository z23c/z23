/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpacejka/zpacejka.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    uint64_t bits = (uint64_t)llround(value * 1000000);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static zp_state rolling(zp_car c, double speed)
{
    zp_state s = {0};
    s.v[ZP_VX] = speed;
    for (int i = 0; i < 4; ++i)
        s.v[ZP_SPIN + i] = speed / c.radius;
    return s;
}

static void formula(void)
{
    zp_tire t = zp_default().tire;
    zp_pair f;
    t.longitudinal = (zp_curve){10, 2, 0.8, 0, 10, 0.01, -0.1};
    t.lateral = t.longitudinal;
    double n = t.reference_load;
    assert(zp_force(&t, n, 0.09, -0.01, &f));
    assert(fabs(f.x - (0.8 * n + 10)) < 1e-10 && f.y == 10);
    assert(zp_force(&t, 2 * n, -0.01, 0.09, &f));
    assert(fabs(f.y - (1.4 * n + 10)) < 1e-10);
    assert(zp_force(&t, n, 1e8, -0.01, &f));
    assert(fabs(f.x - 10) < 6e-6);
    assert(zp_force(&t, 0, 0, 0, &f) && f.x == 0 && f.y == 0);
    for (int i = -20; i <= 20; ++i) {
        for (int j = -20; j <= 20; ++j) {
            assert(zp_force(&t, n, i * 0.01, j * 0.01, &f));
            assert(sqrt(f.x * f.x + f.y * f.y) <= t.mu * n);
            record(f.x);
            record(f.y);
        }
    }
    t.lateral_scale = 0.7;
    assert(zp_force(&t, n, 0.09, 0.09, &f));
    assert(fabs(hypot(f.x, f.y / 0.7) - n) < 1e-9);
}

static void equilibrium(zp_car c)
{
    zp_state s = {0}, d;
    zp_input u = {0};
    zp_contact w;
    assert(zp_rate(&c, &u, &s, &d, &w));
    double total = 0;
    for (int i = 0; i < 4; ++i)
        total += w.normal[i];
    assert(fabs(total - c.mass * c.gravity) < 1e-9);
    for (int i = 0; i < ZP_COUNT; ++i)
        assert(fabs(d.v[i]) < 1e-12);
    s = rolling(c, 10);
    s.v[ZP_KAPPA] = 0.03;
    u = (zp_input){.engine_torque = 100, .gear = 2, .bias = 0.5};
    assert(zp_rate(&c, &u, &s, &d, &w));
    assert(fabs(d.v[ZP_KAPPA] + 1) < 1e-12);
    assert(w.torque[2] == 190 && w.torque[3] == 570);
    assert(w.torque[0] == 0 && w.torque[1] == 0);
    s.v[ZP_ROLL] = 0.01;
    assert(zp_rate(&c, &u, &s, &d, &w));
    double diff = (w.normal[1] - w.normal[0]);
    c.axle[0].bar = 0;
    assert(zp_rate(&c, &u, &s, &d, &w));
    assert(fabs(diff - (w.normal[1] - w.normal[0]) - 2 * 6500 * c.track * 0.01) < 1e-9);
}

static void braking(zp_car c)
{
    zp_state s = rolling(c, 35), d;
    zp_input u = {.brake = 350};
    zp_contact w;
    for (int i = 0; i < 6000; ++i)
        assert(zp_step(&c, &u, &s, 0.001, &s));
    assert(zp_rate(&c, &u, &s, &d, &w));
    double length = c.front + c.rear;
    double transfer = w.normal[0] + w.normal[1] - c.mass * c.gravity * c.rear / length;
    double exact = -c.mass * d.v[ZP_VX] * c.height / length;
    assert(exact > 700 && s.v[ZP_PITCH] > 0);
    assert(fabs(transfer - exact) < 1e-6);
    record(transfer);
}

static void skidpad(zp_car c)
{
    zp_state s = rolling(c, 6), d;
    zp_input u = {.steer = 0.1, .gear = 2};
    zp_contact w;
    double length = c.front + c.rear;
    double radius = length / tan(u.steer);
    for (int i = 0; i < 6000; ++i) {
        double speed = hypot(s.v[ZP_VX], s.v[ZP_VY]);
        u.engine_torque = 200 * (6 - speed);
        assert(zp_step(&c, &u, &s, 0.001, &s));
    }
    assert(zp_rate(&c, &u, &s, &d, &w));
    assert(fabs(length / tan(w.steer[0]) + c.track / 2 - radius) < 1e-12);
    assert(fabs(length / tan(w.steer[1]) - c.track / 2 - radius) < 1e-12);
    double speed = hypot(s.v[ZP_VX], s.v[ZP_VY]);
    double accel = hypot(d.v[ZP_VX], d.v[ZP_VY]);
    double path = hypot(radius, c.rear);
    assert(fabs(speed - 6) < 0.01 && fabs(d.v[ZP_R]) < 1e-5);
    assert(fabs(speed / d.v[ZP_YAW] - path) < 0.01 * path);
    assert(fabs(accel - speed * speed / path) < 0.01 * accel);
    assert(w.normal[1] > w.normal[0] && w.normal[3] > w.normal[2]);
    record(accel);
    record(speed / d.v[ZP_YAW]);
}

static void guards(zp_car c)
{
    zp_input u = {.steer = 0.2};
    zp_state s = rolling(c, 8), out;
    zp_pair f = {1, 2};
    assert(!zp_force(NULL, 1, 0, 0, &f));
    assert(!zp_force(&c.tire, DBL_MAX, 0, 0, &f));
    assert(!zp_force(&c.tire, 100, NAN, 0, &f));
    assert(f.x == 1 && f.y == 2);
    assert(!zp_step(NULL, &u, &s, 0.001, &out));
    assert(!zp_step(&c, NULL, &s, 0.001, &out));
    assert(!zp_step(&c, &u, &s, NAN, &out));
    assert(zp_step(&c, &u, &s, 0.001, &out));
    assert(zp_step(&c, &u, &s, 0.001, &s));
    for (int i = 0; i < ZP_COUNT; ++i)
        assert(s.v[i] == out.v[i]);
    s.v[ZP_R] = DBL_MAX;
    assert(!zp_step(&c, &u, &s, 0.001, &s) && s.v[ZP_R] == DBL_MAX);
    c.mass = NAN;
    assert(!zp_step(&c, &u, &out, 0.001, &out));
}

int main(void)
{
    formula();
    equilibrium(zp_default());
    braking(zp_default());
    skidpad(zp_default());
    guards(zp_default());
    assert(digest == UINT64_C(0x6ddb209817191dc6));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
