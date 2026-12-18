/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpacejka/zpacejka.h"
#include <math.h>

static bool range(double x, double lo, double hi)
{
    return x >= lo && x <= hi;
}

static bool axle_ok(zp_axle a)
{
    return (a.layout == ZP_STRUT || a.layout == ZP_WISHBONE) &&
           range(a.spring, 1, 1e7) && range(a.damper, 0, 1e6) &&
           range(a.bar, 0, 1e7) && range(a.arm, 0.01, 2) &&
           range(a.pickup, 0.01, a.arm) && range(a.inclination, -1.5, 1.5);
}

static bool car_ok(const zp_car *c)
{
    for (int i = 0; i < 3; ++i)
        if (!range(c->inertia[i], 1, 1e7))
            return false;
    return range(c->mass, 1, 1e6) && range(c->gravity, 0.1, 30) &&
           range(c->front, 0.1, 10) && range(c->rear, 0.1, 10) &&
           range(c->height, 0, 5) && range(c->track, 0.1, 5) &&
           range(c->radius, 0.01, 2) && range(c->wheel_inertia, 0.01, 100) &&
           range(c->final_drive, 0.1, 50);
}

static bool controls_ok(const zp_car *c, const zp_input *u)
{
    return axle_ok(c->axle[0]) && axle_ok(c->axle[1]) &&
           range(c->tire.length_x, 0.001, 100) && range(c->tire.length_y, 0.001, 100) &&
           range(u->steer, -1.2, 1.2) && range(u->engine_torque, -1e5, 1e5) &&
           range(u->gear, -20, 20) && range(u->bias, -1, 1) &&
           range(u->brake, 0, 1e5) &&
           fabs(tan(u->steer)) * c->track < 2 * (c->front + c->rear);
}

static bool state_ok(const zp_state *s)
{
    for (int i = 0; i < ZP_COUNT; ++i)
        if (!(fabs(s->v[i]) <= 1e6))
            return false;
    return fabs(s->v[ZP_PITCH]) < 1.5 && fabs(s->v[ZP_ROLL]) < 1.5;
}

static double suspension(const zp_car *c, const double *v, const double *d,
                         int axle, double x, double y)
{
    zp_axle a = c->axle[axle];
    double ratio = cos(a.inclination);
    if (a.layout == ZP_WISHBONE)
        ratio *= a.pickup / a.arm;
    double static_share = (axle ? c->front : c->rear) / (c->front + c->rear);
    double compression = -v[ZP_Z] + x * v[ZP_PITCH] - y * v[ZP_ROLL];
    double speed = -v[ZP_VZ] + x * d[ZP_PITCH] - y * d[ZP_ROLL];
    double spring = ratio * ratio * (a.spring * compression + a.damper * speed);
    double bar = -2 * a.bar * y * v[ZP_ROLL];
    return fmax(0, 0.5 * c->mass * c->gravity * static_share + spring + bar);
}

typedef struct {
    double fx, fy, fz, mx, my, mz;
    double forward, left;
} balance;

static bool wheel(const zp_car *c, const zp_input *u, const double *v, double *d,
                  int i, zp_contact *w, balance *b)
{
    double x = i < 2 ? c->front : -c->rear;
    double side = i % 2 ? -1 : 1;
    double y = side * c->track * 0.5;
    double turn = tan(u->steer);
    double angle = i < 2 ? atan2(turn * (c->front + c->rear),
                                c->front + c->rear - y * turn) : 0;
    double cs = cos(angle), sn = sin(angle);
    double vx = b->forward - y * d[ZP_YAW];
    double vy = b->left + x * d[ZP_YAW];
    double along = vx * cs + vy * sn;
    double across = vy * cs - vx * sn;
    double speed = fmax(fabs(along), 0.5);
    double spin = v[ZP_SPIN + i];
    double k = v[ZP_KAPPA + i], a = v[ZP_ALPHA + i];
    d[ZP_KAPPA + i] = (spin * c->radius - along - k * speed) / c->tire.length_x;
    d[ZP_ALPHA + i] = (-atan2(across, speed) - a) * speed / c->tire.length_y;

    w->normal[i] = suspension(c, v, d, i / 2, x, y);
    w->steer[i] = angle;
    if (!zp_force(&c->tire, w->normal[i], k, a, &w->force[i]))
        return false;
    double drive = u->engine_torque * u->gear * c->final_drive;
    w->torque[i] = i < 2 ? 0 : 0.5 * drive * (1 - side * u->bias);
    double brake = u->brake * tanh(spin);
    d[ZP_SPIN + i] = (w->torque[i] - brake - c->radius * w->force[i].x) /
                     c->wheel_inertia;

    double fx = cs * w->force[i].x - sn * w->force[i].y;
    double fy = sn * w->force[i].x + cs * w->force[i].y;
    b->fx += fx;
    b->fy += fy;
    b->fz += w->normal[i];
    b->mx += y * w->normal[i] + c->height * fy;
    b->my -= x * w->normal[i] + c->height * fx;
    b->mz += x * fy - y * fx;
    return true;
}

static void dynamics(const zp_car *car, const double *v, double *d, balance b)
{
    double cy = cos(v[ZP_YAW]), sy = sin(v[ZP_YAW]);
    d[ZP_X] = v[ZP_VX];
    d[ZP_Y] = v[ZP_VY];
    d[ZP_Z] = v[ZP_VZ];
    d[ZP_VX] = (cy * b.fx - sy * b.fy) / car->mass;
    d[ZP_VY] = (sy * b.fx + cy * b.fy) / car->mass;
    d[ZP_VZ] = b.fz / car->mass - car->gravity;

    /* Rotate moments from the level heading frame into principal axes. */
    double cr = cos(v[ZP_ROLL]), sr = sin(v[ZP_ROLL]);
    double cp = cos(v[ZP_PITCH]), sp = sin(v[ZP_PITCH]);
    double z = sp * b.mx + cp * b.mz;
    double p = v[ZP_P], q = v[ZP_Q], r = v[ZP_R];
    const double *j = car->inertia;
    d[ZP_P] = (cp * b.mx - sp * b.mz + (j[1] - j[2]) * q * r) / j[0];
    d[ZP_Q] = (cr * b.my + sr * z + (j[2] - j[0]) * r * p) / j[1];
    d[ZP_R] = (cr * z - sr * b.my + (j[0] - j[1]) * p * q) / j[2];
}

bool zp_rate(const zp_car *c, const zp_input *u, const zp_state *s,
             zp_state *rate, zp_contact *contact)
{
    if (!c || !u || !s || !rate || !contact || !car_ok(c) ||
        !controls_ok(c, u) || !state_ok(s))
        return false;
    zp_state result = {0};
    zp_contact wheels = {0};
    const double *v = s->v;
    double *d = result.v;
    double roll = v[ZP_ROLL], pitch = v[ZP_PITCH];
    d[ZP_YAW] = (sin(roll) * v[ZP_Q] + cos(roll) * v[ZP_R]) / cos(pitch);
    d[ZP_PITCH] = cos(roll) * v[ZP_Q] - sin(roll) * v[ZP_R];
    d[ZP_ROLL] = v[ZP_P] + sin(pitch) * d[ZP_YAW];
    double cy = cos(v[ZP_YAW]), sy = sin(v[ZP_YAW]);
    balance b = {.forward = cy * v[ZP_VX] + sy * v[ZP_VY],
                 .left = cy * v[ZP_VY] - sy * v[ZP_VX]};
    for (int i = 0; i < 4; ++i)
        if (!wheel(c, u, v, d, i, &wheels, &b))
            return false;
    dynamics(c, v, d, b);
    *rate = result;
    *contact = wheels;
    return true;
}

bool zp_step(const zp_car *c, const zp_input *u, const zp_state *s,
             double dt, zp_state *out)
{
    if (!s || !out || !range(dt, 1e-9, 0.01))
        return false;
    zp_state stage = *s, k[4];
    zp_contact w;
    for (int j = 0; j < 4; ++j) {
        if (!zp_rate(c, u, &stage, &k[j], &w))
            return false;
        double scale = j < 2 ? dt / 2 : dt;
        for (int i = 0; i < ZP_COUNT; ++i)
            stage.v[i] = s->v[i] + scale * k[j].v[i];
    }
    for (int i = 0; i < ZP_COUNT; ++i)
        stage.v[i] = s->v[i] + dt / 6 * (k[0].v[i] + 2 * k[1].v[i] +
                                        2 * k[2].v[i] + k[3].v[i]);
    if (!state_ok(&stage))
        return false;
    *out = stage;
    return true;
}
