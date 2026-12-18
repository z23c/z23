/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsuspension/zsuspension.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    uint64_t word = (uint64_t)llround(value * 1e6);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)word) * UINT64_C(1099511628211);
        word >>= 8;
    }
}

static zs_result readout(zs_car c, zs_state s, zs_input u)
{
    zs_result r;
    assert(zs_measure(&c, &s, &u, &r));
    for (int i = 0; i < 4; ++i) record(r.normal[i]);
    return r;
}

static void equilibrium(void)
{
    zs_car c = zs_default();
    zs_state s = {0};
    zs_input u = {0};
    for (int i = 0; i < 3000; ++i) assert(zs_step(&c, &s, &u, .001));
    zs_result r = readout(c, s, u);
    double front = r.normal[0] + r.normal[1], rear = r.normal[2] + r.normal[3];
    double weight = (c.sprung + 4 * c.unsprung) * c.gravity;
    assert(fabs(front + rear - weight) < 1e-9);
    assert(fabs(front - weight * c.b / (c.a + c.b)) < 1e-9);
    assert(fabs(rear - weight * c.a / (c.a + c.b)) < 1e-9);
    for (int i = 0; i < ZS_DOF; ++i) assert(fabs(s.v[i]) < 1e-11);
}

static void steering(void)
{
    zs_car c = zs_default();
    for (int i = -10; i <= 10; ++i) {
        zs_input u = {.steer = .06 * i};
        zs_result r = readout(c, (zs_state){0}, u);
        double in = fabs(r.steer[i < 0]), out = fabs(r.steer[i >= 0]);
        record(r.steer[0]);
        if (!i) {
            assert(in == 0 && out == 0);
            continue;
        }
        assert(in > out && r.steer[0] * i > 0 && r.steer[1] * i > 0);
        assert(fabs(1 / tan(out) - 1 / tan(in) - c.track / (c.a + c.b)) < 1e-10);
    }
    c.ackermann_percent = 0;
    zs_result r = readout(c, (zs_state){0}, (zs_input){.steer = .31});
    assert(r.steer[0] == r.steer[1]);
    c.ackermann_percent = 50;
    r = readout(c, (zs_state){0}, (zs_input){.steer = .31});
    double difference = 1 / tan(r.steer[1]) - 1 / tan(r.steer[0]);
    assert(fabs(difference - .5 * c.track / (c.a + c.b)) < 1e-10);
}

static zs_state settle(zs_car c, zs_input u)
{
    zs_state s = {0};
    for (int i = 0; i < 20000; ++i) assert(zs_step(&c, &s, &u, .0005));
    return s;
}

static double bias(zs_car c)
{
    zs_input u = {.ay = 4};
    zs_state s = settle(c, u);
    zs_result r = readout(c, s, u);
    double front = .5 * (r.normal[1] - r.normal[0]);
    double rear = .5 * (r.normal[3] - r.normal[2]);
    double expected = (c.sprung + 4 * c.unsprung) * u.ay * c.height / c.track;
    assert(fabs(front + rear - expected) < 1e-6);
    assert(front > 0 && rear > 0 && s.q[ZS_ROLL] > 0);
    return front / expected;
}

static void planar(void)
{
    zs_car c = zs_default();
    zs_state s = {0};
    zs_input u = {.ax = 2, .ay = -3, .yaw_moment = .5 * c.yaw_inertia};
    for (int i = 0; i < 1000; ++i) assert(zs_step(&c, &s, &u, .001));
    assert(fabs(s.v[ZS_X] - 2) < 1e-12);
    assert(fabs(s.v[ZS_Y] + 3) < 1e-12);
    assert(fabs(s.v[ZS_YAW] - .5) < 1e-12);
    assert(fabs(s.q[ZS_X] - 1.001) < 1e-12);
    assert(fabs(s.q[ZS_Y] + 1.5015) < 1e-12);
    assert(fabs(s.q[ZS_YAW] - .25025) < 1e-12);
}

static void transfers(void)
{
    zs_car c = zs_default();
    double base = bias(c);
    c.arb[0] *= 3;
    assert(bias(c) > base);
    c.arb[1] *= 5;
    assert(bias(c) < base);
    for (int direction = -1; direction <= 1; direction += 2) {
        zs_input u = {.ax = direction * 3};
        c.anti_squat = c.anti_dive = 0;
        zs_state plain = settle(c, u);
        c.anti_squat = direction > 0 ? .6 : 0;
        c.anti_dive = direction < 0 ? .6 : 0;
        zs_state s = settle(c, u);
        zs_result r = readout(c, s, u);
        double front = (c.sprung + 4 * c.unsprung)
            * (c.gravity * c.b - u.ax * c.height) / (c.a + c.b);
        assert(fabs(front - r.normal[0] - r.normal[1]) < 1e-6);
        assert(plain.q[ZS_PITCH] * direction > 0);
        assert(fabs(s.q[ZS_PITCH]) < fabs(plain.q[ZS_PITCH]));
    }
}

static void corners(void)
{
    zs_car c = zs_default();
    zs_state s = {0};
    zs_input u = {0};
    zs_result rest = readout(c, s, u);
    zs_corner k = c.corner[0];
    s.q[ZS_FL] = k.stop_gap + .01;
    for (int sign = -1; sign <= 1; sign += 2) {
        s.v[ZS_FL] = sign;
        zs_result r = readout(c, s, u);
        double bar = c.arb[0] * s.q[ZS_FL];
        double damper = sign > 0 ? k.bump : -k.rebound;
        double force = k.ratio * k.ratio * (k.spring * s.q[ZS_FL] + damper)
            + bar + k.stop_rate * .0001;
        assert(fabs(r.suspension[0] - rest.suspension[0] - force) < 1e-9);
        assert(fabs(r.suspension[1] - rest.suspension[1] + bar) < 1e-9);
        assert(r.normal[0] == 0);
    }
    s.q[ZS_FL] = -k.droop;
    s.v[ZS_FL] = -2;
    assert(zs_step(&c, &s, &u, .0001));
    assert(fabs(readout(c, s, u).travel[0] + k.droop) < 1e-12);
    double moment = c.sprung * s.q[ZS_HEAVE];
    for (int i = ZS_FL; i <= ZS_RR; ++i) moment += c.unsprung * s.q[i];
    double expected = c.unsprung * (-k.droop - 2e-4) + 1e-8 * k.tire * k.droop;
    assert(fabs(moment - expected) < 1e-12);
}

static double square(double x) { return x * x; }

static double energy(zs_car c, zs_state s)
{
    zs_result r = readout(c, s, (zs_input){0});
    double twice = c.sprung * square(s.v[ZS_HEAVE])
        + c.pitch_inertia * square(s.v[ZS_PITCH]) + c.roll_inertia * square(s.v[ZS_ROLL]);
    for (int i = 0; i < 4; ++i) {
        zs_corner k = c.corner[i];
        assert(r.normal[i] > 0 && r.travel[i] < k.stop_gap && r.travel[i] > -k.droop);
        twice += k.tire * square(s.q[ZS_FL + i]) + c.unsprung * square(s.v[ZS_FL + i])
            + k.spring * square(k.ratio * r.travel[i]);
    }
    for (int i = 0; i < 2; ++i)
        twice += c.arb[i] * square(r.travel[2 * i] - r.travel[2 * i + 1]);
    return .5 * twice;
}

static void decay(void)
{
    zs_car c = zs_default();
    zs_input u = {.road = {.012}};
    zs_state s = {0};
    for (int i = 0; i < 200; ++i) assert(zs_step(&c, &s, &u, .00005));
    u.road[0] = 0;
    double initial = energy(c, s), previous = initial;
    int crossings = 0;
    for (int i = 0; i < 100000; ++i) {
        double old = s.q[ZS_HEAVE];
        assert(zs_step(&c, &s, &u, .00005));
        if (old * s.q[ZS_HEAVE] < 0) ++crossings;
        double now = energy(c, s);
        assert(now <= previous + 1e-14);
        previous = now;
    }
    assert(initial > 1 && previous < initial * 1e-8 && crossings > 3);
}

static void guards(void)
{
    zs_car c = zs_default();
    zs_input u = {0};
    zs_state s = {0}, before = s;
    zs_result r;
    assert(!zs_step(NULL, &s, &u, .001));
    assert(!zs_measure(&c, NULL, &u, &r));
    assert(!zs_measure(&c, &s, &u, NULL));
    assert(!zs_measure(&c, &s, &u, (zs_result *)(void *)&s.v[1]));
    assert(!zs_step(&c, &s, (zs_input *)(void *)&s, .001));
    assert(!zs_step(&c, &s, &u, NAN));
    assert(!zs_step(&c, &s, &u, DBL_MAX));
    u.road[3] = NAN;
    assert(!zs_step(&c, &s, &u, .001));
    u.road[3] = 0;
    c.corner[1].ratio = DBL_MAX;
    assert(!zs_step(&c, &s, &u, .001));
    assert(memcmp(&s, &before, sizeof s) == 0);
    c = zs_default();
    s.q[ZS_FL] = 1e8;
    assert(!zs_step(&c, &s, &u, .001));
    assert(s.q[ZS_FL] == 1e8 && s.v[ZS_FL] == 0);
    s.q[ZS_FL] = NAN;
    assert(!zs_measure(&c, &s, &u, &r));
}

int main(void)
{
    equilibrium();
    steering();
    planar();
    transfers();
    corners();
    decay();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
