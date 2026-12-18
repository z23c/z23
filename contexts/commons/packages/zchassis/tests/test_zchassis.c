/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zchassis/zchassis.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static struct zchassis_state rolling(const struct zchassis_car *c, double speed)
{
    struct zchassis_state s = {.vx = speed};
    for (int i = 0; i < 4; ++i) {
        s.omega[i] = speed / c->radius;
        s.rotor[i] = 20;
    }
    return s;
}

static void tires(void)
{
    const double mu[] = {1, .55, .65, .25};
    double peak[4] = {0};
    for (int road = 0; road < 4; ++road) {
        for (int load = 0; load <= 8000; load += 2000) {
            for (int k = -50; k <= 50; ++k) {
                for (int a = -30; a <= 30; ++a) {
                    struct zchassis_force f;
                    assert(zchassis_tire_force(k * .02, a * .02, load, road, &f));
                    assert(hypot(f.fx, f.fy) <= mu[road] * load + 1e-9);
                    if (load == 4000 && a == 0)
                        peak[road] = fmax(peak[road], f.fx);
                }
            }
        }
    }
    assert(peak[0] > 3950 && peak[3] > 980 && peak[3] < .3 * peak[0]);
    struct zchassis_force f;
    assert(zchassis_tire_force(.1, 0, 8000, ZC_DRY, &f));
    double heavy = f.fx;
    assert(zchassis_tire_force(.1, 0, 4000, ZC_DRY, &f));
    assert(heavy < 2 * f.fx);
}

static void geometry_and_drive(void)
{
    struct zchassis_pair p;
    assert(zchassis_ackermann(2.7, 1.6, .35, &p));
    assert(p.left > p.right && p.right > 0);
    assert(fabs(1 / tan(p.right) - 1 / tan(p.left) - 1.6 / 2.7) < 1e-6);
    assert(zchassis_ackermann(2.7, 1.6, -.35, &p));
    assert(p.right < p.left && p.left < 0);
    assert(zchassis_diff_split(ZC_OPEN, 600, 25, 23, &p));
    assert(p.left == 300 && p.right == 300);
    assert(zchassis_diff_split(ZC_LIMITED, 600, 25, 23, &p));
    assert(p.left < p.right && p.left + p.right == 600);
    double limited = p.left;
    assert(zchassis_diff_split(ZC_LOCKED, 600, 25, 23, &p));
    assert(p.left < limited && p.left + p.right == 600);
    struct zchassis_car c = zchassis_default();
    struct zchassis_state s = rolling(&c, 0);
    struct zchassis_input in = {.throttle = .6};
    c.diff = ZC_LOCKED;
    for (int j = 0; j < 100; ++j)
        assert(zchassis_step(&c, &in, &s, .01, &s));
    assert(s.vx > 1 && s.omega[2] == s.omega[3]);
}

static void locked_axle(void)
{
    struct zchassis_car c = zchassis_default();
    c.diff = ZC_LOCKED;
    struct zchassis_state s = rolling(&c, 15);
    struct zchassis_input in = {.brake = .5};
    in.road.compression[2] = .04;
    assert(zchassis_step(&c, &in, &s, .002, &s));
    assert(s.load[2] > s.load[3] && s.omega[2] == s.omega[3]);
    for (int i = 2; i < 4; ++i) {
        assert(fabs(s.slip[i] - (s.omega[i] * c.radius - 15) / 15) < 1e-10);
        double work = .001 * s.brake_torque[i] * (15 / c.radius + s.omega[i]);
        assert(fabs(s.rotor[i] - 20 - work / 3200) < 1e-10);
    }
}

static void check_total(const double f[4], double total)
{
    double sum = 0;
    for (int i = 0; i < 4; ++i) {
        assert(f[i] >= 0);
        sum += f[i];
    }
    assert(fabs(sum - total) < 1e-8);
}

static void suspension(void)
{
    struct zchassis_car c = zchassis_default();
    struct zchassis_road r = {0};
    double f[4], total = c.mass * 9.81 + 200;
    assert(zchassis_suspension_forces(&c, &r, -4, 3, 200, f));
    check_total(f, total);
    assert(fabs(f[0] + f[1] - total / 2 - c.mass * 4 * c.cg_height / c.wheelbase) < 1e-8);
    assert(fabs(f[1] + f[3] - total / 2 - c.mass * 3 * c.cg_height / c.track) < 1e-8);
    r.compression[0] = 2 * c.travel;
    r.velocity[0] = .1;
    assert(zchassis_suspension_forces(&c, &r, 0, 0, 200, f));
    double expected = (c.spring + 2 * c.bar[0]) * c.travel + .1 * c.damping;
    assert(fabs(f[0] - f[1] - expected) < 1e-8);
    r.velocity[3] = -10;
    assert(zchassis_suspension_forces(&c, &r, 0, 0, 200, f));
    assert(f[3] == 0);
    check_total(f, total);
}

static void skidpad(void)
{
    struct zchassis_car c = zchassis_default();
    struct zchassis_state s = rolling(&c, 20);
    struct zchassis_input in = {.steer = .07};
    for (int j = 0; j < 1000; ++j) {
        in.throttle = fmin(1, fmax(0, .2 * (20 - s.vx)));
        assert(zchassis_step(&c, &in, &s, .01, &s));
        if (j < 800)
            continue;
        check_total(s.load, c.mass * 9.81 + s.aero_load);
        assert(s.load[1] > s.load[0] && s.load[3] > s.load[2]);
        assert(s.ay / 9.81 >= .75 && s.ay / 9.81 <= 1.10);
        assert(fabs(s.ay - s.vx * s.yaw_rate) < .01 && s.roll > 0);
    }
    printf("skidpad %.3f g, %.2f m radius\n", s.ay / 9.81, hypot(s.vx, s.vy) / s.yaw_rate);
}

static double stop(enum zchassis_surface surface)
{
    struct zchassis_car c = zchassis_default();
    struct zchassis_state s = rolling(&c, 27.78);
    struct zchassis_input in = {.brake = 1, .surface = surface};
    int samples = 0;
    for (int j = 0; j < 1000 && s.vx > 0; ++j) {
        assert(zchassis_step(&c, &in, &s, .01, &s));
        if (s.vx < 1)
            continue;
        for (int i = 0; i < 4; ++i) {
            assert(s.omega[i] > 0);
            if (j >= 3) {
                assert(s.slip[i] >= -.15 && s.slip[i] <= -.08);
                ++samples;
            }
        }
    }
    assert(samples > 900 && s.vx == 0);
    return s.x;
}

static void thermal(void)
{
    struct zchassis_car c = zchassis_default();
    struct zchassis_input in = {.brake = 1};
    struct zchassis_state s = rolling(&c, 27.78);
    double cold = 0;
    for (int run = 0; run < 13; ++run) {
        s.vx = 27.78;
        for (int i = 0; i < 4; ++i)
            s.omega[i] = s.vx / c.radius;
        double before = s.rotor[0];
        assert(zchassis_step(&c, &in, &s, .002, &s));
        if (!run)
            cold = s.brake_torque[0];
        if (run == 12)
            assert(s.brake_torque[0] < .9 * cold);
        for (int j = 0; j < 500 && s.vx > 0; ++j)
            assert(zchassis_step(&c, &in, &s, .01, &s));
        assert(s.vx == 0 && s.rotor[0] > before);
    }
    double hot = s.rotor[0];
    in.brake = 0;
    s.vx = 20;
    for (int i = 0; i < 4; ++i)
        s.omega[i] = s.vx / c.radius;
    for (int j = 0; j < 500; ++j)
        assert(zchassis_step(&c, &in, &s, .01, &s));
    assert(hot > 350 && s.rotor[0] < hot && s.vx < 20);
    printf("rotor %.1f C, coasting %.1f C\n", hot, s.rotor[0]);
}

static void reject(const struct zchassis_car *c, const struct zchassis_input *in,
                   const struct zchassis_state *s, double dt)
{
    struct zchassis_state out = {.vx = 42, .omega = {1, 2, 3, 4}};
    const struct zchassis_state zero = {0};
    assert(!zchassis_step(c, in, s, dt, &out));
    assert(memcmp(&out, &zero, sizeof out) == 0);
}

static void invalid_step(void)
{
    struct zchassis_car c = zchassis_default();
    struct zchassis_input in = {0};
    struct zchassis_state s = rolling(&c, 20);
    double *fields[] = {&c.mass, &c.wheelbase, &c.track, &c.radius};
    for (int i = 0; i < 4; ++i) {
        double saved = *fields[i];
        *fields[i] = 0;
        reject(&c, &in, &s, .01);
        *fields[i] = -1;
        reject(&c, &in, &s, .01);
        *fields[i] = NAN;
        reject(&c, &in, &s, .01);
        *fields[i] = saved;
    }
    reject(&c, &in, &s, 0);
    reject(&c, &in, &s, -.01);
    reject(&c, &in, &s, NAN);
    reject(NULL, &in, &s, .01);
    reject(&c, NULL, &s, .01);
    reject(&c, &in, NULL, .01);
    assert(!zchassis_step(&c, &in, &s, .01, NULL));
    in.road.velocity[2] = NAN;
    reject(&c, &in, &s, .01);
    in.road.velocity[2] = 0;
    s.rotor[3] = NAN;
    reject(&c, &in, &s, .01);
    assert(!zchassis_step(&c, &in, &s, .01, &s));
    assert(s.vx == 0 && s.rotor[3] == 0);
}

static void invalid_components(void)
{
    struct zchassis_pair p = {1, 2};
    struct zchassis_force f = {1, 2};
    double loads[4] = {1, 2, 3, 4};
    assert(!zchassis_tire_force(NAN, 0, 100, ZC_DRY, &f));
    assert(f.fx == 0 && f.fy == 0);
    assert(!zchassis_ackermann(2, 0, .2, &p));
    assert(p.left == 0 && p.right == 0);
    p = (struct zchassis_pair){1, 2};
    assert(!zchassis_diff_split(ZC_OPEN, NAN, 0, 0, &p));
    assert(p.left == 0 && p.right == 0);
    assert(!zchassis_suspension_forces(NULL, NULL, 0, 0, 0, loads));
    check_total(loads, 0);
    assert(!zchassis_tire_force(0, 0, 1, ZC_DRY, NULL));
    assert(!zchassis_ackermann(2, 1, .1, NULL));
    assert(!zchassis_diff_split(ZC_OPEN, 1, 0, 0, NULL));
    assert(!zchassis_suspension_forces(NULL, NULL, 0, 0, 0, NULL));
}

static void qualify(void);

int main(void)
{
    setbuf(stdout, NULL);
    invalid_step();
    invalid_components();
    locked_axle();
    tires();
    geometry_and_drive();
    suspension();
    skidpad();
    double dry = stop(ZC_DRY), wet = stop(ZC_WET);
    assert(dry >= 32 && dry <= 45 && wet > 1.5 * dry);
    thermal();
    qualify();
    return 0;
}

static double braking(int surface, bool abs_on)
{
    struct zchassis_coupe c = zchassis_sports_coupe();
    c.abs_enabled = abs_on;
    struct zchassis_controls in = {.pedals = {.surface = surface, .brake = 1}};
    struct zchassis_motion s = zchassis_start(&c, 30);
    bool locked = false;
    for (int j = 0; j < 9000 && s.body.vx > 0; ++j) {
        assert(zchassis_run(&c, &in, &s, .01, &s));
        for (int i = 0; i < 4; ++i) {
            if (abs_on)
                assert(s.body.slip[i] > -.25);
            locked |= s.body.slip[i] < -.99;
        }
    }
    assert(s.body.vx == 0 && locked != abs_on);
    printf("surface %d ABS %d %.3f m\n", surface, abs_on, s.body.x);
    return s.body.x;
}

static double corner(double bar)
{
    struct zchassis_coupe c = zchassis_sports_coupe();
    c.car.bar[0] = c.car.bar[1] = bar;
    struct zchassis_controls in = {.pedals.steer = .064};
    struct zchassis_motion s = zchassis_start(&c, 20);
    for (int j = 0; j < 700; ++j) {
        in.pedals.throttle = fmin(1, fmax(0, .5 * (20 - s.body.vx)));
        assert(zchassis_run(&c, &in, &s, .01, &s));
    }
    printf("turn %.4f g roll %.5f rad\n", s.body.ay / 9.81, s.body.roll);
    assert(fabs(s.body.ay / 9.81 - .8) < .025 && fabs(s.body.roll_rate) < .001);
    return s.body.roll;
}

static void launch(void)
{
    struct zchassis_coupe c = zchassis_sports_coupe();
    struct zchassis_controls in = {.pedals.throttle = 1};
    struct zchassis_motion s = zchassis_start(&c, 0), replay = s;
    int j = 0;
    bool falling = false;
    while (s.body.vx < 27.8 && j++ < 700) {
        int gear = s.gear;
        double rpm = s.rpm;
        assert(zchassis_run(&c, &in, &s, .01, &s));
        assert(zchassis_run(&c, &in, &replay, .01, &replay));
        assert(memcmp(&s, &replay, sizeof s) == 0);
        assert(isfinite(s.body.vx) && isfinite(s.rpm));
        if (gear != s.gear) {
            printf("shift %d to %d at %.2f s\n", gear, s.gear, j * .01);
            assert(s.gear == gear + 1);
            assert(s.rpm < rpm);
            falling = true;
        } else if (gear > 1) {
            if (s.rpm > rpm)
                falling = false;
            assert(falling || s.rpm >= rpm);
        }
    }
    printf("launch %.2f s\n", j * .01);
    assert(!falling && j >= 300 && j <= 650 && s.gear == 3);
}

static void qualify(void)
{
    struct zchassis_contact f, pure;
    struct zchassis_tread tread = {70, 0};
    double peak = 0;
    int best = 0;
    for (int i = 0; i <= 100; ++i) {
        assert(zchassis_combined(i * .01, 0, 4000, ZC_DRY, tread, &f));
        if (f.fx > peak) {
            peak = f.fx;
            best = i;
        }
    }
    assert(best >= 8 && best <= 14 && f.fx < .8 * peak);
    assert(zchassis_combined(0, .14, 4000, ZC_DRY, tread, &pure));
    assert(zchassis_combined(-.05, .14, 4000, ZC_DRY, tread, &f));
    assert(fabs(f.fx / peak + .8) < .03 && f.fy < pure.fy && f.mz < 0);
    assert(hypot(f.fx / f.limit_x, f.fy / f.limit_y) < 1);
    double dry = braking(ZC_DRY, true), wet = braking(ZC_WET, true);
    double gravel = braking(ZC_GRAVEL, true), ice = braking(ZC_ICE, true);
    assert(dry < wet && wet < gravel && gravel < ice);
    assert(wet < braking(ZC_WET, false) && ice < braking(ZC_ICE, false));
    launch();
    struct zchassis_coupe c = zchassis_sports_coupe();
    c.car.diff = ZC_LOCKED;
    struct zchassis_motion s = zchassis_start(&c, 10);
    struct zchassis_controls in = {.pedals.steer = .1};
    assert(zchassis_run(&c, &in, &s, .05, &s));
    assert(s.drive[0] == 0 && s.drive[1] == 0 && s.body.omega[2] == s.body.omega[3]);
    double soft = corner(0);
    assert(corner(24000) < .8 * soft);
}
