/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaerofoil/zaerofoil.h"
#include <math.h>

bool za_atmosphere(double h, za_air *out)
{
    if (!out || !(h >= 0 && h <= 20000)) return false;
    const double r = 287.05287, lapse = 0.0065;
    double t = 288.15 - lapse * fmin(h, 11000);
    double p = 101325 * pow(t / 288.15, ZA_G / (r * lapse));
    if (h > 11000) p *= exp(-ZA_G * (h - 11000) / (r * t));
    *out = (za_air){t, p, p / (r * t), sqrt(1.4 * r * t)};
    return true;
}

bool za_pg(double mach, double *out)
{
    if (!out || !(mach >= 0 && mach < 0.8)) return false;
    *out = 1 / sqrt(1 - mach * mach);
    return true;
}

static double smooth(double x)
{
    x = fmax(0, fmin(1, x));
    return x * x * (3 - 2 * x);
}

/* Match Viterna constants at 15 degrees. Fold the rear hemisphere and
   taper the drag correction to zero before the broadside reflection. */
bool za_polar(double alpha, double mach, double ar, double e, za_coeff *out)
{
    double pg;
    if (!out || !za_pg(mach, &pg) || !(fabs(alpha) <= ZA_PI) ||
        !(ar >= 0.1 && ar <= 100) || !(e >= 0.01 && e <= 1)) return false;
    double a = asin(sin(alpha));
    double angle = fabs(a), stall = ZA_PI / 12;
    double slope = 2 * ZA_PI * pg / (1 + 2 / ar);
    double cl = slope * a, cd = 0.018 + 0.12 * a * a;
    double cm = -0.04 * a;
    if (angle > stall) {
        double s = sin(stall), c = cos(stall);
        double peak = 1.11 + 0.018 * fmin(ar, 50);
        double k = (slope * stall - peak * s * c) * s / (c * c);
        double b = (0.018 + 0.12 * stall * stall - peak * s * s) / c;
        double x = sin(angle), y = cos(angle);
        double blend = smooth((angle - stall) / (ZA_PI / 36));
        double deep = peak * x * y + k * y * y / x;
        cl += blend * (copysign(deep, a) - cl);
        cd += blend * (peak * x * x + b * y * smooth(4 * y) - cd);
        cm += blend * (-0.12 * sin(2 * a) - cm);
    }
    if (fabs(alpha) > ZA_PI / 2) {
        cl = -cl;
        cm = -cm;
    }
    *out = (za_coeff){cl, cd + cl * cl / (ZA_PI * ar * e), cm};
    return true;
}

typedef struct {
    za_vec center;
    double ny, nz, area, chord, aspect, deflection;
} strip;

static bool element(strip b, za_vec v, za_vec w, za_air air, za_load *sum)
{
    za_vec r = b.center;
    double u = v.x + w.y * r.z - w.z * r.y;
    double side = v.y + w.z * r.x - w.x * r.z;
    double down = v.z + w.x * r.y - w.y * r.x;
    double n = b.ny * side + b.nz * down;
    double speed = hypot(u, n);
    if (speed == 0) return true;
    double angle = atan2(n, u) + b.deflection;
    za_coeff p;
    if (!za_polar(remainder(angle, 2 * ZA_PI), speed / air.sound,
                  b.aspect, 0.82, &p)) return false;
    double scale = 0.5 * air.density * speed * b.area;
    double fx = scale * (p.cl * n - p.cd * u);
    double fn = -scale * (p.cl * u + p.cd * n);
    double fy = fn * b.ny, fz = fn * b.nz;
    double pitch = scale * speed * b.chord * p.cm;
    sum->force.x += fx;
    sum->force.y += fy;
    sum->force.z += fz;
    sum->moment.x += r.y * fz - r.z * fy;
    sum->moment.y += r.z * fx - r.x * fz + pitch * b.nz;
    sum->moment.z += r.x * fy - r.y * fx - pitch * b.ny;
    return true;
}

static bool valid_control(za_control c)
{
    return fabs(c.aileron) <= 0.6 && fabs(c.elevator) <= 0.6 &&
           fabs(c.rudder) <= 0.6 && c.throttle >= 0 && c.throttle <= 1 &&
           c.thrust_max >= 0 && c.thrust_max <= 1e6 && fabs(c.torque_max) <= 1e6;
}

static bool surfaces(za_vec v, za_vec w, za_control c, za_air air, za_load *sum)
{
    const double d = ZA_PI / 30;
    for (int sign = -1; sign <= 1; sign += 2) {
        for (int i = 0; i < 8; ++i) {
            double span = (i + 0.5) * 0.625;
            strip wing = {{0.15, sign * span * cos(d), -span * sin(d)},
                          sign * sin(d), cos(d), 1, 1.6, 6.25,
                          i >= 4 ? -sign * 0.45 * c.aileron : 0};
            if (!element(wing, v, w, air, sum)) return false;
        }
        strip tail = {{-4, sign * 0.9, 0}, 0, 1, 1.62, 0.9, 4, 0.6 * c.elevator};
        if (!element(tail, v, w, air, sum)) return false;
    }
    strip fin = {{-3.8, 0, -1}, 1, 0, 2, 1, 2, 0.55 * c.rudder};
    return element(fin, v, w, air, sum);
}

bool za_loads(const za_state *state, const za_control *control, za_load *out)
{
    if (!state || !control || !out || !valid_control(*control)) return false;
    za_air air;
    if (!za_atmosphere(-state->position.z, &air)) return false;
    za_vec v = state->velocity, w = state->rates;
    if (!(hypot(hypot(v.x, v.y), v.z) < 0.8 * air.sound) ||
        !(hypot(hypot(w.x, w.y), w.z) <= 100)) return false;
    za_load sum = {0};
    if (!surfaces(v, w, *control, air, &sum)) return false;
    sum.force.x += control->throttle * control->thrust_max;
    sum.moment.x += control->throttle * control->torque_max;
    *out = sum;
    return true;
}
