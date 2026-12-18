/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpacejka/zpacejka.h"
#include <math.h>
#include <float.h>

zp_car zp_default(void)
{
    return (zp_car){
        .mass = 1400, .gravity = 9.81, .front = 1.35, .rear = 1.45,
        .track = 1.6, .height = 0.54, .inertia = {600, 2200, 2300},
        .radius = 0.32, .wheel_inertia = 1.6, .final_drive = 3.8,
        .axle = {
            {ZP_STRUT, 37000, 3400, 6500, 0.4, 0.4, 0.18},
            {ZP_WISHBONE, 49000, 4400, 5000, 0.4, 0.32, 0.1}
        },
        .tire = {
            .longitudinal = {11, 1.8, 1, 0.5, 0, 0, -0.08},
            .lateral = {15, 1.4, 1, 0.4, 0, 0, -0.1},
            .reference_load = 3500, .mu = 1, .lateral_scale = 1, .length_x = 0.3, .length_y = 0.45
        }
    };
}

static bool curve_ok(zp_curve c)
{
    return c.b > 0 && c.b <= 1000 && c.c > 0 && c.c <= 3 &&
           c.d >= 0 && c.d <= 10 && fabs(c.e) <= 10 &&
           fabs(c.sv) <= 1e6 && fabs(c.sh) <= 10 && fabs(c.sensitivity) <= 1;
}

static double pure(zp_curve c, double slip, double load, double delta)
{
    double x = c.b * (slip + c.sh);
    double peak = load * fmax(0, c.d + c.sensitivity * delta);
    return peak * sin(c.c * atan(x - c.e * (x - atan(x)))) + c.sv;
}

static bool tire_ok(const zp_tire *t)
{
    return t->reference_load >= 1 && t->reference_load <= 1e8 &&
           t->mu >= 0 && t->mu <= 10 &&
           t->lateral_scale >= 0.01 && t->lateral_scale <= 1 &&
           curve_ok(t->longitudinal) && curve_ok(t->lateral);
}

bool zp_force(const zp_tire *t, double load, double kappa, double alpha, zp_pair *out)
{
    if (!t || !out || !(load >= 0 && load <= 1e9) ||
        !(fabs(kappa) <= 1e8 && fabs(alpha) <= 1e8))
        return false;
    if (!tire_ok(t))
        return false;

    double delta = load / t->reference_load - 1;
    double fx = pure(t->longitudinal, kappa, load, delta);
    double fy = pure(t->lateral, alpha, load, delta);
    double limit = t->mu * load;
    double norm = hypot(fx, fy / t->lateral_scale);
    double weight = norm > limit ? (1 - 4 * DBL_EPSILON) * (limit / norm) : 1;
    *out = (zp_pair){fx * weight, fy * weight};
    return true;
}
