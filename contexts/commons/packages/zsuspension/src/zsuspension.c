/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsuspension/zsuspension.h"
#include <math.h>
#include <stdint.h>
#include <stddef.h>

zs_car zs_default(void)
{
    zs_car c = {
        .sprung = 1200, .unsprung = 40, .gravity = 9.81,
        .a = 1.2, .b = 1.5, .track = 1.6, .height = .55,
        .pitch_inertia = 2100, .roll_inertia = 560, .yaw_inertia = 2400,
        .arb = {12000, 9000}, .ackermann_percent = 100
    };
    for (int i = 0; i < 4; ++i)
        c.corner[i] = (zs_corner){40000, .9, 2600, 3900, .06, 2e7, .12, 220000};
    return c;
}

static bool between(double x, double lo, double hi)
{
    return x >= lo && x <= hi;
}

static bool corner_ok(zs_corner k)
{
    return between(k.spring, 1, 1e9) && between(k.ratio, .001, 10)
        && between(k.bump, 0, 1e8) && between(k.rebound, 0, 1e8)
        && between(k.stop_gap, 0, 10) && between(k.stop_rate, 0, 1e12)
        && between(k.droop, .0001, 10) && between(k.tire, 1, 1e9);
}

static double mass(const zs_car *c)
{
    return c->sprung + 4 * c->unsprung;
}

static bool body_ok(const zs_car *c)
{
    return between(c->sprung, 1, 1e7) && between(c->unsprung, .01, 1e5)
        && between(c->gravity, .01, 100) && between(c->a, .01, 100)
        && between(c->b, .01, 100) && between(c->track, .01, 100)
        && between(c->height, 0, 100) && between(c->pitch_inertia, .01, 1e10)
        && between(c->roll_inertia, .01, 1e10) && between(c->yaw_inertia, .01, 1e10);
}

static bool car_ok(const zs_car *c)
{
    if (!body_ok(c) || !between(c->arb[0], 0, 1e9) || !between(c->arb[1], 0, 1e9)
        || !between(c->anti_dive, 0, 1) || !between(c->anti_squat, 0, 1)
        || !between(c->ackermann_percent, 0, 100)) return false;
    double end = c->a < c->b ? c->a : c->b;
    if (mass(c) * end <= 2 * c->unsprung * (c->a + c->b)) return false;
    for (int i = 0; i < 4; ++i)
        if (!corner_ok(c->corner[i])) return false;
    return true;
}

static bool state_ok(const zs_state *s)
{
    for (int j = 0; j < ZS_DOF; ++j)
        if (!between(s->q[j], -1e9, 1e9)
            || !between(s->v[j], -1e7, 1e7)) return false;
    return true;
}

static bool input_ok(const zs_input *u)
{
    for (int i = 0; i < 4; ++i)
        if (!between(u->road[i], -100, 100)) return false;
    return between(u->steer, -1.56, 1.56) && between(u->ax, -1e4, 1e4)
        && between(u->ay, -1e4, 1e4) && between(u->yaw_moment, -1e12, 1e12);
}

static bool overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x < y ? y - x < n : x - y < m;
}

#define OVERLAP(a, b) overlap(a, sizeof *(a), b, sizeof *(b))

static bool valid(const zs_car *c, const zs_state *s, const zs_input *u)
{
    return c && s && u && !OVERLAP(c, s) && !OVERLAP(c, u) && !OVERLAP(s, u)
        && car_ok(c) && state_ok(s) && input_ok(u);
}

/* Arms about the sprung centroid, with the wheel masses at their axles. */
static double arm(const zs_car *c, int i)
{
    double front = c->a + 2 * c->unsprung * (c->a - c->b) / c->sprung;
    return i < 2 ? front : front - (c->a + c->b);
}

static double side(const zs_car *c, int i)
{
    return (i % 2 == 0 ? .5 : -.5) * c->track;
}

static double travel(const zs_car *c, const double *q, int i)
{
    return q[ZS_FL + i] - q[ZS_HEAVE] - arm(c, i) * q[ZS_PITCH]
        - side(c, i) * q[ZS_ROLL];
}

static double preload(const zs_car *c, int i)
{
    return .5 * mass(c) * c->gravity * (i < 2 ? c->b : c->a) / (c->a + c->b);
}

static double elastic(zs_corner k, double z, double speed)
{
    double stop = z > k.stop_gap ? z - k.stop_gap : 0;
    double damping = speed > 0 ? k.bump : k.rebound;
    return k.ratio * k.ratio * (k.spring * z + damping * speed)
        + k.stop_rate * stop * stop;
}

static void evaluate(const zs_car *c, const zs_state *s, const zs_input *u, zs_result *r)
{
    double t = tan(u->steer);
    double offset = .005 * c->ackermann_percent * c->track * t / (c->a + c->b);
    r->steer[0] = atan2(t, 1 - offset);
    r->steer[1] = atan2(t, 1 + offset);
    double anti = u->ax < 0 ? c->anti_dive : c->anti_squat;
    double bypass = .5 * anti * mass(c) * u->ax * c->height / (c->a + c->b);
    for (int i = 0; i < 4; ++i)
        r->travel[i] = travel(c, s->q, i);
    for (int i = 0; i < 4; ++i) {
        double base = preload(c, i);
        double tire = base + c->corner[i].tire * (u->road[i] - s->q[ZS_FL + i]);
        r->normal[i] = tire > 0 ? tire : 0;
        double bar = c->arb[i / 2] * (r->travel[i] - r->travel[i ^ 1]);
        r->suspension[i] = base - c->unsprung * c->gravity + bar
            + elastic(c->corner[i], r->travel[i], travel(c, s->v, i))
            + (i < 2 ? -bypass : bypass);
    }
}

bool zs_measure(const zs_car *c, const zs_state *s, const zs_input *u, zs_result *r)
{
    if (!r || !valid(c, s, u) || OVERLAP(r, c) || OVERLAP(r, s) || OVERLAP(r, u))
        return false;
    evaluate(c, s, u, r);
    return true;
}

static void accelerate(const zs_car *c, zs_state *s, const zs_input *u, double dt)
{
    zs_result r;
    evaluate(c, s, u, &r);
    double lift = -c->sprung * c->gravity;
    double pitch = mass(c) * u->ax * c->height;
    double roll = mass(c) * u->ay * c->height;
    for (int i = 0; i < 4; ++i) {
        double force = r.suspension[i];
        lift += force;
        pitch += arm(c, i) * force;
        roll += side(c, i) * force;
        s->v[ZS_FL + i] += dt * ((r.normal[i] - force) / c->unsprung - c->gravity);
    }
    s->v[ZS_X] += dt * u->ax;
    s->v[ZS_Y] += dt * u->ay;
    s->v[ZS_YAW] += dt * u->yaw_moment / c->yaw_inertia;
    s->v[ZS_HEAVE] += dt * lift / c->sprung;
    s->v[ZS_PITCH] += dt * pitch / c->pitch_inertia;
    s->v[ZS_ROLL] += dt * roll / c->roll_inertia;
}

/* An inelastic limit impulse acts equally on wheel and body. */
static void limit(const zs_car *c, zs_state *s, int i)
{
    double gap = travel(c, s->q, i) + c->corner[i].droop;
    if (gap >= 0) return;
    double x = arm(c, i), y = side(c, i);
    double speed = travel(c, s->v, i);
    double inv = 1 / c->unsprung + 1 / c->sprung
        + x * x / c->pitch_inertia + y * y / c->roll_inertia;
    s->q[ZS_FL + i] -= gap;
    /* Translate all heights together to preserve the mass centre. */
    double shift = gap * c->unsprung / mass(c);
    s->q[ZS_HEAVE] += shift;
    for (int j = ZS_FL; j <= ZS_RR; ++j) s->q[j] += shift;
    if (speed >= 0) return;
    double impulse = -speed / inv;
    s->v[ZS_FL + i] += impulse / c->unsprung;
    s->v[ZS_HEAVE] -= impulse / c->sprung;
    s->v[ZS_PITCH] -= impulse * x / c->pitch_inertia;
    s->v[ZS_ROLL] -= impulse * y / c->roll_inertia;
}

bool zs_step(const zs_car *c, zs_state *s, const zs_input *u, double dt)
{
    if (!valid(c, s, u) || !between(dt, 1e-9, .001)) return false;
    zs_state next = *s;
    accelerate(c, &next, u, dt);
    for (int j = 0; j < ZS_DOF; ++j)
        next.q[j] += dt * next.v[j];
    for (int i = 0; i < 4; ++i)
        limit(c, &next, i);
    if (!state_ok(&next)) return false;
    *s = next;
    return true;
}
