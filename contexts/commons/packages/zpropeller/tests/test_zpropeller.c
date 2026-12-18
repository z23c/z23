/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpropeller/zpropeller.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.14159265358979323846;
static const zp_rotor rotor = {0.2, 1, 0.12, 1.6, 0.45, 3, 101};
static const zp_flight cruise = {.density = 1.225, .rpm = 1800, .speed = 30};
static zp_station stations[101];

static zp_result solve(zp_flight flight)
{
    zp_result a;
    assert(zp_solve(&rotor, &flight, stations, 101, &a));
    assert(stations[100].radius == rotor.radius);
    assert(stations[100].loss == 0 && stations[100].thrust_per_m == 0);
    assert(stations[100].torque_per_m == 0);
    return a;
}

static void momentum(double speed)
{
    for (size_t i = 0; i < 100; ++i) {
        zp_station b = stations[i];
        double u = 60 * pi * b.radius;
        double axial = speed + b.induced;
        double phi = atan2(axial, u * (1 - b.swirl_factor));
        double gap = 1.5 * (1 - b.radius) / (b.radius * sin(phi));
        assert(fabs(b.loss - 2 / pi * acos(exp(-gap))) < 1e-13);
        double flux = 4 * pi * cruise.density * b.radius * b.loss * axial;
        assert(fabs(b.thrust_per_m - flux * b.induced) < 1e-9);
        assert(fabs(b.torque_per_m - flux * b.radius * u * b.swirl_factor) < 1e-9);
        if (speed > 0) assert(fabs(b.axial_factor * speed - b.induced) < 1e-12);
    }
}

static void performance(void)
{
    zp_flight f = cruise;
    f.speed = 0;
    zp_result a = solve(f);
    momentum(0);
    assert(a.thrust > 0 && a.torque > 0 && a.efficiency == 0);
    assert(a.power >= a.thrust * sqrt(a.thrust / (2 * f.density * pi)));
    double peak = 0;
    bool falling = false;
    for (int v = 1; v <= 46; ++v) {
        f.speed = v;
        zp_result b = solve(f);
        assert(b.thrust > 0 && b.thrust < a.thrust);
        assert(b.efficiency > 0 && b.efficiency <= 1);
        assert(fabs(b.efficiency - v * b.thrust / b.power) < 1e-12);
        assert(b.advance == v / 60.0);
        assert(fabs(b.ct - b.thrust / (1.225 * 900 * 16)) < 1e-14);
        assert(fabs(b.cp - b.power / (1.225 * 27000 * 32)) < 1e-14);
        if (b.efficiency < a.efficiency) falling = true;
        if (falling) assert(b.efficiency < a.efficiency);
        peak = fmax(peak, b.efficiency);
        a = b;
    }
    assert(falling && peak > 0.5 && peak < 0.95);
    momentum(46);
}

static void moments(void)
{
    zp_flight f = cruise;
    assert(solve(f).yaw == 0);
    f.alpha = 0.12;
    f.pitch_rate = 0.25;
    zp_result a = solve(f);
    assert(a.yaw < 0);
    assert(a.gyro_pitch == 0);
    assert(fabs(a.gyro_yaw - 0.45 * 60 * pi * 0.25) < 1e-12);
    f.alpha = -f.alpha;
    f.yaw_rate = 0.125;
    zp_result b = solve(f);
    assert(fabs(a.yaw + b.yaw) < 1e-12);
    assert(fabs(b.gyro_pitch + 0.45 * 60 * pi * 0.125) < 1e-12);
    f.alpha = 0;
    f.sideslip = 0.12;
    b = solve(f);
    assert(b.yaw == 0 && fabs(b.pitch - a.yaw) < 1e-12);
}

static void guards(void)
{
    zp_flight f = cruise;
    f.rpm = 0;
    zp_result a = solve(f);
    assert(a.thrust == 0 && a.torque == 0 && a.power == 0);
    assert(a.advance == 0 && a.efficiency == 0 && zp_digest(&a) != 0);
    zp_rotor r = rotor;
    assert(!zp_solve(NULL, &f, stations, 101, &a));
    assert(!zp_solve(&r, NULL, stations, 101, &a));
    assert(!zp_solve(&r, &f, NULL, 101, &a));
    assert(!zp_solve(&r, &f, stations, 101, NULL));
    assert(!zp_solve(&r, &f, stations, 100, &a));
    assert(!zp_solve(&r, &f, stations, SIZE_MAX, &a));
    assert(!zp_solve(&r, &f, stations, 101, (void *)&stations[99]));
    assert(!zp_solve(&r, &f, stations, 101, (void *)&f));
    f.speed = NAN;
    assert(!zp_solve(&r, &f, stations, 101, &a));
    r.radius = DBL_MAX;
    assert(!zp_solve(&r, &cruise, stations, 101, &a));
    r.radius = r.hub;
    assert(!zp_solve(&r, &cruise, stations, 101, &a));
}

int main(void)
{
    performance();
    moments();
    guards();
    zp_result a = solve(cruise), b;
    assert(zp_govern(&rotor, &cruise, a.torque, -0.05, 0.1, stations, 101, &b));
    assert(fabs(b.collective) < 1e-12 && fabs(a.torque - b.torque) < 1e-10);
    assert(!zp_govern(&rotor, &cruise, 1e8, 0, 0.1, stations, 101, &b));
    uint64_t digest = zp_digest(&a);
    b = solve(cruise);
    assert(digest && digest == zp_digest(&b));
    b.thrust += 1;
    assert(digest != zp_digest(&b));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
