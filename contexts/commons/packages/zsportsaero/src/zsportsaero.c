/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsportsaero/zsportsaero.h"
#include <math.h>
#include <stdint.h>
#include <stddef.h>

bool zsa_preset(zsa_sport sport, zsa_ball *out)
{
    static const zsa_ball balls[] = {
        [ZSA_GOLF]       = {0.04593, 0.021335, 0.40, 0.50, 0.23,  65000, 0.34, 0.004},
        [ZSA_TENNIS]     = {0.057,   0.0335,   0.65, 0.65, 0.53, 135000, 0.42, 0.012},
        [ZSA_SOCCER]     = {0.43,    0.11,     0.66, 0.48, 0.20, 220000, 0.32, 0.008},
        [ZSA_BASEBALL]   = {0.145,   0.0366,   0.40, 0.50, 0.30, 155000, 0.38, 0.008},
        [ZSA_BASKETBALL] = {0.62,    0.12,     0.66, 0.47, 0.19, 310000, 0.30, 0.008}
    };
    if (!out || (unsigned)sport >= sizeof balls / sizeof balls[0]) return false;
    *out = balls[sport];
    return true;
}

static zsa_vec add(zsa_vec a, zsa_vec b)
{
    return (zsa_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static zsa_vec scale(zsa_vec a, double s)
{
    return (zsa_vec){a.x*s, a.y*s, a.z*s};
}

static zsa_vec cross(zsa_vec a, zsa_vec b)
{
    return (zsa_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static double norm(zsa_vec v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

static bool bounded(zsa_vec v, double limit)
{
    return fabs(v.x) <= limit && fabs(v.y) <= limit && fabs(v.z) <= limit;
}

static bool valid_state(zsa_state s)
{
    return bounded(s.position, 1e6) && bounded(s.velocity, 1e4) && bounded(s.omega, 1e5);
}

static bool unit(double x)
{
    return x >= 0 && x <= 1;
}

static bool valid_ball(const zsa_ball *b)
{
    return b && b->mass >= 0.001 && b->mass <= 10 &&
           b->radius >= 0.001 && b->radius <= 1 &&
           b->inertia_factor >= 0.01 && unit(b->inertia_factor) &&
           unit(b->cd_low_re) && unit(b->cd_high_re) &&
           b->critical_re >= 1 && b->critical_re <= 1e8 &&
           unit(b->lift_limit) && unit(b->torque_coefficient);
}

static bool valid_air(const zsa_air *a)
{
    return a && a->gravity >= 0 && a->gravity <= 100 &&
           (a->density == -1 || (a->density >= 0 && a->density <= 10)) &&
           fabs(a->elevation) <= 11000 && bounded(a->wind, 500) && bounded(a->shear, 10);
}

static bool separate(const zsa_state *out, const void *p, size_t size)
{
    uintptr_t x = (uintptr_t)out, y = (uintptr_t)p;
    return x >= y ? x-y >= size : y-x >= sizeof *out;
}

static double drag(const zsa_ball *b, double re)
{
    double t = re / b->critical_re;
    t *= t;
    t *= t;
    return b->cd_high_re + (b->cd_low_re-b->cd_high_re)/(1+t*t);
}

static bool rate(const zsa_ball *b, const zsa_air *a, zsa_state s, zsa_state *d)
{
    if (!valid_state(s)) return false;
    double h = fmax(0, s.position.z);
    double rho = a->density;
    if (rho == -1) {
        double altitude = a->elevation + h;
        if (altitude < -1000 || altitude > 11000) return false;
        rho = 1.225 * pow(1 - 0.0065*altitude/288.15, 4.25588);
    }
    zsa_vec wind = add(a->wind, scale(a->shear, h));
    zsa_vec v = add(s.velocity, scale(wind, -1));
    double speed = norm(v);
    double r = b->radius;
    double re = 2*r*rho*speed/1.81e-5;
    double q = 0.5*rho*3.141592653589793*r*r*speed/b->mass;
    d->position = s.velocity;
    d->velocity = scale(v, -q*drag(b, re));
    d->velocity.z -= a->gravity;
    zsa_vec axis = cross(s.omega, v);
    double n = norm(axis);
    /* Cancel the axis norm against the transverse spin ratio. */
    double denom = 0.12*speed*speed + r*n;
    if (denom > 0) {
        double lift = q*speed*b->lift_limit*r/denom;
        d->velocity = add(d->velocity, scale(axis, lift));
    }
    /* Torque opposes rotation and scales with surface speed and airspeed. */
    d->omega = scale(s.omega, -q*b->torque_coefficient/b->inertia_factor);
    return true;
}

static zsa_state advance(zsa_state s, zsa_state d, double dt)
{
    return (zsa_state){add(s.position, scale(d.position, dt)),
                       add(s.velocity, scale(d.velocity, dt)),
                       add(s.omega, scale(d.omega, dt))};
}

static bool publish(zsa_state s, zsa_state *out)
{
    if (!valid_state(s)) return false;
    *out = s;
    return true;
}

bool zsa_step(const zsa_ball *b, const zsa_air *a, const zsa_state *in,
              double dt, zsa_state *out)
{
    if (!out || !in || !valid_ball(b) || !valid_air(a) || !(dt > 0 && dt <= 1))
        return false;
    if (!separate(out, in, sizeof *in) || !separate(out, b, sizeof *b) ||
        !separate(out, a, sizeof *a)) return false;
    zsa_state k[4], stage = *in;
    const double weights[] = {1, 2, 2, 1};
    for (int i = 0; i < 4; ++i) {
        if (!rate(b, a, stage, &k[i])) return false;
        stage = advance(*in, k[i], i < 2 ? dt/2 : dt);
    }
    zsa_state next = *in;
    for (int i = 0; i < 4; ++i)
        next = advance(next, k[i], dt*weights[i]/6);
    return publish(next, out);
}

bool zsa_bounce(const zsa_ball *b, const zsa_turf *t,
                const zsa_state *in, zsa_state *out)
{
    if (!out || !in || !valid_ball(b) || !t || !unit(t->normal) ||
        !unit(t->tangent) || !(t->friction >= 0 && t->friction <= 10)) return false;
    if (!separate(out, in, sizeof *in) || !separate(out, b, sizeof *b) ||
        !separate(out, t, sizeof *t) || !valid_state(*in) || in->velocity.z >= 0)
        return false;
    zsa_state s = *in;
    zsa_vec arm = {0, 0, -b->radius};
    zsa_vec slip = add(s.velocity, cross(s.omega, arm));
    slip.z = 0;
    double speed = norm(slip);
    double limit = -t->friction*(1+t->normal)*s.velocity.z;
    double gain = (1+t->tangent)/(1+1/b->inertia_factor);
    if (gain*speed > limit) gain = limit/speed;
    zsa_vec dv = scale(slip, -gain);
    s.velocity = add(s.velocity, dv);
    s.velocity.z = -t->normal*in->velocity.z;
    s.omega = add(s.omega, scale(cross(arm, dv),
                  1/(b->inertia_factor*b->radius*b->radius)));
    return publish(s, out);
}
