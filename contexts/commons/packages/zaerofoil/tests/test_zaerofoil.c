/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaerofoil/zaerofoil.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t bits = (uint64_t)llround(x * 1e6);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void near(double actual, double expected)
{
    assert(fabs(actual / expected - 1) < 0.002);
    record(actual);
}

static void atmosphere(void)
{
    za_air a;
    assert(za_atmosphere(0, &a));
    near(a.density, 1.225);
    near(a.sound, 340.29);
    near(a.pressure, 101325);
    near(a.temperature, 288.15);
    assert(za_atmosphere(11000, &a));
    near(a.temperature, 216.65);
    near(a.density, 0.36392);
    near(a.pressure, 22632);
    assert(za_atmosphere(20000, &a));
    near(a.density, 0.088035);
    near(a.pressure, 5474.9);
    double pg = 0;
    for (int i = 0; i < 80; ++i) {
        double previous = pg;
        assert(za_pg(i / 100.0, &pg) && pg > previous);
        record(pg);
    }
    assert(za_pg(0.6, &pg));
    near(pg, 1.25);
}

static za_coeff polar(double degrees)
{
    za_coeff p;
    assert(za_polar(degrees * (ZA_PI / 180), 0, 6, 0.8, &p));
    return p;
}

static void stall(void)
{
    for (int i = 0; i <= 180; ++i) {
        za_coeff a = polar(i), b = polar(-i);
        assert(a.cd > 0 && fabs(a.cd - b.cd) < 1e-12);
        assert(fabs(a.cl + b.cl) < 1e-12 && fabs(a.cm + b.cm) < 1e-12);
        record(a.cl);
        record(a.cd);
        record(a.cm);
    }
    assert(polar(15).cl > polar(45).cl);
    assert(polar(10).cl > polar(85).cl);
    assert(fabs(polar(90).cl) < 1e-12 && polar(90).cd > 1);
    assert(polar(135).cl < 0 && fabs(polar(180).cl) < 1e-12);
    za_coeff a = polar(5), b;
    assert(za_polar(ZA_PI / 36, 0, 6, 0.4, &b));
    near(b.cd - a.cd, a.cl * a.cl / (ZA_PI * 6 * 0.8));
    near(a.cl, 1.5 * ZA_PI * ZA_PI / 36);
}

static void equilibrium(void)
{
    za_solution p;
    assert(za_trim(55, 1000, &p));
    za_control c = p.control;
    double thrust = c.throttle * c.thrust_max;
    c.throttle = 0;
    za_load f;
    assert(za_loads(&p.state, &c, &f));
    double ca = cos(p.alpha), sa = sin(p.alpha);
    double lift = f.force.x * sa - f.force.z * ca;
    double drag = -f.force.x * ca - f.force.z * sa;
    assert(fabs(lift + thrust * sa - ZA_MASS * ZA_G) < 1e-7);
    assert(fabs(thrust * ca - drag) < 1e-7);
    assert(fabs(f.moment.y) < 1e-7);
    record(p.alpha);
    record(p.control.elevator);
    record(p.control.throttle);
    for (int i = 0; i < 500; ++i) {
        assert(za_step(&p.state, &p.control, 0.01, &p.state));
        assert(fabs(p.state.position.z + 1000) < 0.1);
    }
    assert(fabs(p.state.position.x - 275) < 1e-6);
    record(p.state.position.z);
}

static void stability(void)
{
    za_solution p;
    assert(za_trim(60, 2000, &p));
    za_state s = p.state;
    za_load f;
    s.velocity.z += 0.5;
    assert(za_loads(&s, &p.control, &f) && f.moment.y < 0);
    s = p.state;
    s.velocity.y = 0.5;
    assert(za_loads(&s, &p.control, &f));
    assert(f.moment.z > 0 && f.moment.x < 0);
    record(f.moment.z);
    record(f.moment.x);
    s = p.state;
    s.rates.x = 0.1;
    assert(za_loads(&s, &p.control, &f) && f.moment.x < 0);
    p.control.aileron = 0.1;
    assert(za_loads(&p.state, &p.control, &f) && f.moment.x > 0);
    p.control.aileron = 0;
    p.control.rudder = 0.1;
    assert(za_loads(&p.state, &p.control, &f) && f.moment.z > 0);
    p.control.rudder = 0;
    p.control.torque_max = -120;
    assert(za_step(&p.state, &p.control, 0.01, &s));
    assert(s.rates.x < 0 && s.attitude.x < 0);
    record(s.rates.x);
}

static void rotation(void)
{
    za_state s = {.position.z = -1000, .attitude.w = 1, .rates.z = 0.4};
    za_control c = {0};
    za_state next;
    const double dt = 0.001;
    assert(za_step(&s, &c, dt, &next));
    assert(za_step(&s, &c, dt, &s));
    assert(s.position.z == next.position.z && s.attitude.z == next.attitude.z);
    near(s.velocity.z, ZA_G * dt);
    near(s.position.z + 1000, 0.5 * ZA_G * dt * dt);
    near(s.attitude.z, sin(0.2 * dt));
    near(s.attitude.w, cos(0.2 * dt));
    /* Multi-step high-rate yaw rotation verifies unit stage quaternions. */
    za_state fast = {.position.z = -1000, .attitude.w = 1, .rates.z = 2.0};
    const double h = 0.05;
    for (int i = 0; i < 10; ++i) {
        assert(za_step(&fast, &c, h, &fast));
        double norm2 = fast.attitude.w * fast.attitude.w +
                       fast.attitude.x * fast.attitude.x +
                       fast.attitude.y * fast.attitude.y +
                       fast.attitude.z * fast.attitude.z;
        assert(fabs(norm2 - 1.0) < 1e-12);
    }
    double yaw = 2.0 * atan2(fast.attitude.z, fast.attitude.w);
    assert(fabs(yaw - 1.0) < 0.03);
}

static void guards(void)
{
    za_air air;
    za_coeff a;
    za_solution p;
    double x;
    assert(!za_atmosphere(0, NULL) && !za_atmosphere(NAN, &air));
    assert(!za_atmosphere(-1, &air) && !za_atmosphere(20001, &air));
    assert(!za_pg(0, NULL) && !za_pg(0.8, &x) && !za_pg(NAN, &x));
    assert(!za_polar(0, 0, 1, 1, NULL) && !za_polar(NAN, 0, 1, 1, &a));
    assert(!za_polar(0, 0, DBL_MAX, 1, &a) && !za_polar(0, 0, 1, 0, &a));
    assert(!za_trim(55, 0, NULL) && !za_trim(DBL_MAX, 0, &p));
    assert(!za_trim(1, 0, &p) && !za_trim(NAN, 0, &p));
}

static void state_guards(void)
{
    za_solution p;
    assert(za_trim(55, 1000, &p));
    za_state s = p.state;
    za_load f;
    assert(!za_loads(NULL, &p.control, &f) && !za_loads(&s, NULL, &f));
    assert(!za_loads(&s, &p.control, NULL));
    assert(!za_step(&s, &p.control, NAN, &s) && s.position.x == 0);
    assert(!za_step(NULL, &p.control, 0.01, &s));
    assert(!za_step(&s, NULL, 0.01, &s) && !za_step(&s, &p.control, 0.01, NULL));
    s.velocity.x = DBL_MAX;
    assert(!za_loads(&s, &p.control, &f));
    s = p.state;
    s.attitude.w = NAN;
    assert(!za_step(&s, &p.control, 0.01, &s));
    p.control.thrust_max = DBL_MAX;
    assert(!za_loads(&p.state, &p.control, &f));
}

int main(void)
{
    atmosphere();
    stall();
    equilibrium();
    stability();
    rotation();
    guards();
    state_guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
