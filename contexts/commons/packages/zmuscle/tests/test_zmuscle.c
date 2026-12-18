/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmuscle/zmuscle.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zmuscle_fiber base = {
    .optimal_length = 1, .max_force = 100, .max_speed = 2,
    .eccentric_limit = 1.5, .resting_angle = 0.3,
    .radius_a = 2, .radius_b = 0.75, .moment_arm = 0.04,
    .tau_act = 0.01, .tau_deact = 0.05, .length = 1,
    .activation = 1, .excitation = 1
};

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t bits = (uint64_t)llround(x * 1e8);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void curves(void)
{
    assert(zmuscle_active(1) == 1);
    assert(fabs(zmuscle_active(0.75) - exp(-1)) < 1e-15);
    assert(zmuscle_active(0.4) == 0 && zmuscle_active(1.6) == 0);
    assert(zmuscle_active(0.400001) < 1e-11 && zmuscle_active(1.599999) < 1e-11);
    assert(zmuscle_passive(0.8) == 0 && zmuscle_passive(1) == 0);
    assert(fabs(zmuscle_passive(1.6) - 1) < 1e-14);
    assert(zmuscle_velocity(0, 1.5) == 1);
    assert(zmuscle_velocity(-1, 1.5) == 0 && zmuscle_velocity(-2, 1.5) == 0);
    assert(zmuscle_velocity(-0.5, 1.5) == 1.0 / 6.0);
    assert(zmuscle_velocity(0.1, 1.5) == 1.25);
    assert(zmuscle_velocity(DBL_MAX, 1.5) == 1.5);
    for (int i = 1; i < 100; ++i) {
        double x = i / 100.0;
        double ecc = zmuscle_velocity(x, 1.5);
        double con = zmuscle_velocity(-x, 1.5);
        assert(ecc > 1 && ecc <= 1.5);
        assert(con > 0 && con < 1);
        assert(zmuscle_active(1 - x) < 1 && zmuscle_active(1 + x) < 1);
        record(ecc);
        record(con);
    }
}

static void activation(void)
{
    double rise = 0, fall = 1;
    for (int i = 1; i <= 100; ++i) {
        double up = zmuscle_activate(rise, 1, 0.001, 0.01, 0.05);
        double down = zmuscle_activate(fall, 0, 0.001, 0.01, 0.05);
        assert(up > rise && up <= 1 && down < fall && down >= 0);
        assert(up > 1 - down);
        assert(fabs(up - (1 - exp(-i / 10.0))) < 1e-14);
        assert(fabs(down - exp(-i / 50.0)) < 1e-14);
        rise = up;
        fall = down;
        record(up);
        record(down);
    }
    assert(zmuscle_activate(1, 0.25, DBL_MAX, 0.01, 0.05) == 0.25);
    assert(isnan(zmuscle_activate(0, 2, 1, 1, 2)));
    assert(isnan(zmuscle_activate(0, 1, -1, 1, 2)));
    assert(isnan(zmuscle_activate(0, 1, 1, 2, 2)));
}

static void volume(void)
{
    const double pi = acos(-1);
    double initial = pi * base.radius_a * base.radius_b * base.optimal_length;
    zmuscle_joint j = {.inertia = 2};
    zmuscle_fiber f = base;
    for (int i = 700; i <= 1400; ++i) {
        f.length = i / 1000.0;
        zmuscle_result r;
        assert(zmuscle_step(&f, 1, 0, &r, 1, &j));
        assert(fabs(pi * r.radius_a * r.radius_b * f.length - initial) < 1e-12);
        assert(fabs(r.radius_a / r.radius_b - base.radius_a / base.radius_b) < 1e-14);
        assert(fabs(f.length * sin(r.angle) - sin(base.resting_angle)) < 1e-14);
        assert(fabs(r.tendon_force - r.muscle_force * cos(r.angle)) < 1e-12);
        record(r.radius_a);
        record(r.tendon_force);
    }
}

static void combined_force(void)
{
    zmuscle_fiber f = base;
    f.length = 1.3;
    f.activation = 0;
    f.velocity = -1;
    zmuscle_joint j = {.inertia = 1};
    zmuscle_result r;
    double passive = 100 * expm1(2) / expm1(4);
    assert(zmuscle_step(&f, 1, 0, &r, 1, &j));
    assert(fabs(r.muscle_force - passive) < 1e-12);
    assert(zmuscle_step(&f, 1, 0.01, &r, 1, &j));
    double active = 100 * (1 - exp(-1)) * exp(-1.44) / 6;
    assert(fabs(r.muscle_force - (passive + active)) < 1e-12);
    record(r.muscle_force);
}

static void joint_motion(void)
{
    zmuscle_fiber f[2] = {base, base};
    f[1].moment_arm *= -1;
    zmuscle_result r[2];
    zmuscle_joint j = {.inertia = 2};
    assert(zmuscle_step(f, 2, 0.1, r, 2, &j));
    assert(r[0].muscle_force == 100 && j.speed == 0 && j.angle == 0);
    f[1].velocity = -2;
    assert(zmuscle_step(f, 2, 0.1, r, 2, &j));
    assert(r[1].torque == 0 && fabs(j.speed - 0.2 * cos(0.3)) < 1e-14);
    assert(fabs(j.angle - 0.02 * cos(0.3)) < 1e-14);
    f[0].velocity = -2;
    f[1].velocity = 0.2;
    assert(zmuscle_step(f, 2, 0.1, r, 2, &j));
    assert(r[1].muscle_force == 125 && j.speed < 0);
    record(j.speed);
}

static void guards(void)
{
    zmuscle_fiber f[2] = {base, base};
    zmuscle_joint j = {.inertia = 1, .speed = 3};
    zmuscle_result r[2] = {{.torque = 17}};
    assert(!zmuscle_step(NULL, 2, 1, r, 2, &j));
    assert(!zmuscle_step(f, 2, 1, NULL, 2, &j));
    assert(!zmuscle_step(f, 2, 1, r, 2, NULL));
    assert(!zmuscle_step(f, 0, 1, r, 2, &j));
    assert(!zmuscle_step(f, 2, 1, r, 1, &j));
    assert(!zmuscle_step(f, SIZE_MAX, 1, r, SIZE_MAX, &j));
    assert(!zmuscle_step(f, 2, 1, (void *)&f[1], 2, &j));
    assert(!zmuscle_step(f, 2, 1, r, 2, (void *)&r[1]));
    assert(!zmuscle_step(f, 2, NAN, r, 2, &j));
    f[1].length = 0.1;
    assert(!zmuscle_step(f, 2, 1, r, 2, &j));
    f[1].length = NAN;
    assert(!zmuscle_step(f, 2, 1, r, 2, &j));
    f[1] = base;
    f[1].moment_arm = DBL_MAX;
    assert(!zmuscle_step(f, 2, 1, r, 2, &j));
    f[1] = base;
    assert(!zmuscle_step(f, 2, DBL_MAX, r, 2, &j));
    assert(j.speed == 3 && j.angle == 0 && r[0].torque == 17);
}

int main(void)
{
    curves();
    activation();
    volume();
    combined_force();
    joint_motion();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
