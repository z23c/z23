/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgearbox/zgearbox.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    uint64_t v = (uint64_t)(int64_t)(value * 10000);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)v) * UINT64_C(1099511628211);
        v >>= 8;
    }
}

static void motor(void)
{
    zg_curve c = {ZG_ICE, 3, {{0, 100, 0}, {4000, 200, 0}, {6000, 160, -0.02}},
                  800, 6000, 52};
    double t;
    assert(zg_torque(&c, 400, 0, &t) && t > 50);
    assert(zg_torque(&c, 1000, 1, &t) && t == 115.625);
    record(t);
    assert(zg_torque(&c, 5000, 1, &t) && t == 185);
    assert(zg_torque(&c, 3400, 0, &t) && t == -26);
    assert(zg_torque(&c, 6000, 1, &t) && t == -52);
    c.motor = ZG_ELECTRIC;
    assert(zg_torque(&c, 0, 1, &t) && t == 100);
    assert(zg_torque(&c, 0, 0, &t) && t == 0);
    assert(!zg_torque(&c, 0, 1, &c.drag));
    c.table[1].rpm = 0;
    assert(!zg_torque(&c, 0, 1, &t));
}

static void transmission(void)
{
    zg_box b = {8, -3, {4, 3, 2, 1.5, 1.25, 1, 0.9, 0.75}, 4, 0.875, 1500, 4000};
    zg_shaft s;
    int next;
    for (int g = -1; g <= 8; ++g) {
        double r = g < 0 ? -3 : g ? b.forward[g-1] : 0;
        double speed = g < 0 ? -25 : 25;
        assert(zg_transmit(&b, g, 128, speed, &s));
        assert(s.torque == 128 * r * 4 * 0.875 && s.speed == speed * r * 4);
        assert(fabs(s.torque * speed - 128 * s.speed * b.efficiency) < 1e-9);
        record(s.torque);
        record(s.speed);
    }
    assert(zg_shift(&b, 1, 4100, &next) && next == 2);
    assert(zg_shift(&b, next, 3075, &next) && next == 2);
    assert(zg_shift(&b, 2, 1400, &next) && next == 1);
    assert(!zg_shift(&b, 1, 4100, &b.gears));
    assert(!zg_transmit(&b, 9, 1, 2, &s));
    assert(!zg_transmit(&b, 1, DBL_MAX, 2, &s));
    assert(!zg_transmit(NULL, 1, 1, 2, &s));
    b.efficiency = 0.5;
    assert(zg_transmit(&b, 1, -100, 10, &s));
    assert(s.torque * 10 * b.efficiency == -100 * s.speed);
    b.efficiency = 0;
    assert(!zg_transmit(&b, 1, -100, 10, &s));
    zg_link l = {ZG_CLUTCH, 120, 100, 0.5, 200, 5, 2};
    zg_transfer t;
    assert(zg_couple(&l, &t) && t.input_torque == 50);
    l.input_speed = 200;
    assert(zg_couple(&l, &t) && t.input_torque == -100);
    l.kind = ZG_CONVERTER;
    l.input_speed = 0;
    assert(zg_couple(&l, &t) && t.input_torque == 2 * t.engine_load);
    record(t.input_torque);
}

static void axle(void)
{
    zg_axle a = {ZG_OPEN, 400, 20, 40, 3, 2};
    zg_split s;
    assert(zg_distribute(&a, &s) && s.left == 200 && s.right == 200);
    assert(s.carrier_speed == 30 && s.right_speed == 40);
    a.kind = ZG_VISCOUS;
    assert(zg_distribute(&a, &s) && s.left == 240 && s.right == 160);
    a.viscosity = 20;
    for (int k = ZG_HELICAL; k <= ZG_LOCKED; ++k) {
        a.kind = (zg_diff)k;
        assert(zg_distribute(&a, &s));
        assert(s.left == 3 * s.right && s.left + s.right == 400);
        assert(s.left_speed + s.right_speed == 2 * s.carrier_speed);
        record(s.left);
    }
    assert(s.left_speed == 30 && s.right_speed == 30);
    a.torque = -400;
    a.left_speed = -20;
    a.right_speed = -40;
    assert(zg_distribute(&a, &s) && s.left == -300 && s.right == -100);
    a.bias_ratio = NAN;
    assert(!zg_distribute(&a, &s) && s.left == -300);
}

static zg_input road(void)
{
    return (zg_input){.dt = 0.001, .speed = 25, .radius = 0.25, .track = 1.5,
                      .brake_limit = 1000, .yaw_gain = 1200,
                      .wheel_speed = {100, 100, 100, 100}};
}

static double ice(bool enabled)
{
    zg_input p = road();
    p.abs_on = enabled;
    p.brake = 1;
    zg_control state = {0};
    double worst = 0;
    for (int n = 0; n < 5000; ++n) {
        assert(zg_update(&p, &state));
        double slip = -state.slip[0];
        if (slip > worst) worst = slip;
        /* Quarter vehicle mass 350 kg, wheel inertia 1 kg m², peak friction 0.1. */
        double force = 0.1 * 350 * 9.81 * (slip < 0.1 ? 10 * slip : 1);
        double torque = force * p.radius - state.pressure[0] * p.brake_limit;
        double w = p.wheel_speed[0] + torque * p.dt;
        for (int i = 0; i < 4; ++i) p.wheel_speed[i] = w > 0 ? w : 0;
        p.speed -= force * p.dt / 350;
    }
    assert(p.speed < 21);
    record(worst);
    return worst;
}

static void control(void)
{
    zg_input p = road();
    zg_control s = {0};
    p.esp_on = true;
    for (int d = -1; d <= 1; d += 2) {
        p.target_yaw = d * 0.5;
        p.yaw = d * 0.75;
        assert(zg_update(&p, &s) && s.yaw_moment == -d * 300);
        assert(s.pressure[d > 0 ? ZG_FR : ZG_FL] > 0);
        record(s.yaw_moment);
        p.yaw = d * 0.25;
        assert(zg_update(&p, &s) && s.yaw_moment == d * 300);
        assert(s.pressure[d > 0 ? ZG_RL : ZG_RR] > 0);
    }
    p.throttle = 1;
    p.tcs_on = true;
    p.wheel_speed[0] = 120;
    assert(zg_update(&p, &s) && fabs(s.throttle - 0.5) < 1e-12);
    p.wheel_speed[3] = NAN;
    assert(!zg_update(&p, &s) && s.yaw_moment == 300);
    assert(!zg_update(&p, NULL));
    union { zg_input in; zg_control out; } u = {.in = road()};
    assert(!zg_update(&u.in, &u.out));
}

static void four_wheel_spin(void)
{
    zg_input p = road();
    zg_control out = {0};
    p.throttle = 1;
    p.tcs_on = true;
    for (int i = 0; i < 4; ++i) p.wheel_speed[i] = 120;
    assert(zg_update(&p, &out));
    assert(fabs(out.throttle - 0.5) < 1e-12);
}

int main(void)
{
    motor();
    transmission();
    axle();
    control();
    four_wheel_spin();
    double modulated = ice(true);
    assert(modulated > 0.09 && modulated < 0.2);
    assert(ice(false) == 1);
    assert(digest == UINT64_C(0x17719ba3f58c699c));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
