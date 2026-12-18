/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaerowing/zaerowing.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.14159265358979323846;
static const zaerowing_foil foil = {8, 0.8, 0.01, 0, 0.25, 0.15};

static zaerowing_polar sample(double a, double m, double h)
{
    zaerowing_polar p;
    assert(zaerowing_section(&foil, a, 0, m, h, &p));
    return p;
}

static void close_to(double a, double b)
{
    assert(fabs(a - b) < 1e-11 * (1 + fabs(b)));
}

static void smooth(double a)
{
    double h = 1e-7;
    zaerowing_polar l = sample(a - h, 0, 1), p = sample(a, 0, 1);
    zaerowing_polar r = sample(a == pi ? -pi + h : a + h, 0, 1);
    assert(fabs(l.cl + r.cl - 2*p.cl) / h < 3e-5);
    assert(fabs(l.cd + r.cd - 2*p.cd) / h < 3e-5);
    assert(fabs(l.cm + r.cm - 2*p.cm) / h < 3e-5);
}

static void polars(void)
{
    zaerowing_polar p = sample(0, 0, 10);
    assert(p.cl == 0 && p.cd == foil.cd0 && p.cm == 0);
    close_to(sample(1e-5, 0, 1).cl / 1e-5, 2*pi*8/10);
    assert(sample(0.4, 0, 1).cl < sample(0.25, 0, 1).cl);
    close_to(sample(0.75*pi, 0, 1).cl, -1);
    close_to(sample(pi/2, 0, 1).cd, 2 + foil.cd0);
    assert(zaerowing_section(&foil, 0.1, 0.1, 0, 1, &p) && p.cl == 0);
    smooth(0.25);
    smooth(-0.25);
    smooth(0.4);
    smooth(-0.4);
    smooth(pi);
}

static void corrections(void)
{
    zaerowing_polar low = sample(0.1, 0, 0.2), high = sample(0.1, 0, 10);
    double di = high.cl * high.cl / (pi * 0.8 * 8);
    assert(low.cd > foil.cd0 && low.cd < high.cd && low.induced < high.induced);
    close_to(low.induced, di * 10.24 / 11.24);
    close_to(sample(0.1, 0, DBL_MAX).induced, di);
    assert(sample(0.1, 0, 0).induced == 0);
    double limit = sample(0.1, 0.85, 1).cl;
    close_to(limit, high.cl / sqrt(1 - 0.85*0.85));
    assert(sample(0.1, 1, 1).cl == limit && sample(0.1, DBL_MAX, 1).cl == limit);
}

static zaerowing_loads run(zaerowing_state s, const zaerowing_strip *wing)
{
    zaerowing_loads a;
    assert(zaerowing_integrate(&s, wing, 2, 2, &a));
    return a;
}

static uint64_t flight(zaerowing_strip *wing)
{
    zaerowing_state s = {.height = 100};
    zaerowing_loads a = run(s, wing);
    assert(a.force.x == 0 && a.force.y == 0 && a.force.z == 0);
    assert(a.moment.x == 0 && a.moment.y == 0 && a.moment.z == 0);
    s.velocity.x = 50;
    double rho = 101325 / (287.05287 * 288.15);
    close_to(run(s, wing).force.x, -rho * 2500 * foil.cd0);
    s.omega.x = 1;
    a = run(s, wing);
    assert(a.moment.x < 0 && a.force.z == 0);
    double speed = hypot(50, 2);
    zaerowing_polar p = sample(atan2(2, 50), speed / sqrt(1.4*287.05287*288.15), 10);
    close_to(a.moment.x, -2 * rho * speed * (50*p.cl + 2*p.cd));
    s.omega.x = 0;
    s.aileron = 0.05;
    s.flap = 0.06;
    a = run(s, wing);
    assert(a.moment.x > 0 && a.moment.z < 0);
    assert(a.digest == run(s, wing).digest);
    s.altitude = 15000;
    zaerowing_loads thin = run(s, wing);
    assert(thin.digest != a.digest && fabs(thin.force.z) < fabs(a.force.z));
    return a.digest;
}

static void moments(const zaerowing_strip *wing)
{
    zaerowing_state s = {.velocity.x = 50, .height = 100, .flap = 0.31, .omega.x = 2};
    /* The descending strip has passed peak lift. */
    assert(run(s, wing).moment.x > 0);
    zaerowing_strip tail[2] = {wing[0], wing[1]};
    for (int i = 0; i < 2; ++i) {
        tail[i].arm.x = -4;
        tail[i].elevator_gain = 0.5;
        tail[i].foil.cm0 = -0.02;
    }
    s.omega.x = 0;
    s.flap = 0;
    s.elevator = 0.1;
    zaerowing_loads a = run(s, tail);
    double rho = 101325 / (287.05287 * 288.15);
    close_to(a.moment.y, 4*a.force.z - rho * 2500 * 1.25 * 0.02);
    assert(a.moment.y < 0);
    tail[0].bank = tail[1].bank = pi/2;
    zaerowing_loads fin = run(s, tail);
    close_to(fin.force.y, -a.force.z);
    close_to(fin.moment.z, a.moment.y);
}

static void guards(zaerowing_strip *wing)
{
    zaerowing_state s = {};
    zaerowing_loads a = {.digest = 42};
    assert(!zaerowing_integrate(NULL, wing, 2, 2, &a));
    assert(!zaerowing_integrate(&s, NULL, 2, 2, &a));
    assert(!zaerowing_integrate(&s, wing, 2, 2, NULL));
    assert(!zaerowing_integrate(&s, wing, 2, 1, &a));
    assert(!zaerowing_integrate(&s, wing, SIZE_MAX, SIZE_MAX, &a));
    assert(!zaerowing_integrate(&s, wing, 2, 2, (void *)wing));
    s.velocity.x = DBL_MAX;
    assert(!zaerowing_integrate(&s, wing, 2, 2, &a));
    s.velocity.x = 50;
    wing[1].area = NAN;
    assert(!zaerowing_integrate(&s, wing, 2, 2, &a));
    assert(a.digest == 42);
    zaerowing_polar p;
    assert(!zaerowing_section(&foil, NAN, 0, 0, 0, &p));
    assert(!zaerowing_section(&foil, 0, 0, INFINITY, 0, &p));
}

int main(void)
{
    zaerowing_strip wing[2] = {};
    for (int i = 0; i < 2; ++i) {
        wing[i] = (zaerowing_strip){.arm.y = i ? 2 : -2, .area = 1, .span = 10,
            .chord = 1.25, .flap_gain = 1, .aileron_gain = i ? -1 : 1, .foil = foil};
    }
    polars();
    corrections();
    uint64_t digest = flight(wing);
    moments(wing);
    guards(wing);
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
