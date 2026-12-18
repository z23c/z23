/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zchassis/zchassis.h"
#include <math.h>
#include <stddef.h>

static bool within(double x, double lo, double hi)
{
    return isfinite(x) && x >= lo && x <= hi;
}

static double clamp(double x, double lo, double hi)
{
    return fmin(hi, fmax(lo, x));
}

struct zchassis_car zchassis_default(void)
{
    return (struct zchassis_car){
        .mass = 1500, .wheelbase = 2.7, .track = 1.6, .radius = .32, .cg_height = .52,
        .spring = 32000, .damping = 2800, .bar = {12000, 9000}, .travel = .09,
        .drag = .40, .downforce = .20, .gear = 9, .diff = ZC_LIMITED
    };
}

static bool geometry(double length, double track)
{
    return within(length, .5, 20) && within(track, .5, 10);
}

static bool valid_suspension(const struct zchassis_car *c)
{
    return within(c->spring, 0, 1e6) && within(c->damping, 0, 1e5)
        && within(c->bar[0], 0, 1e6) && within(c->bar[1], 0, 1e6)
        && within(c->travel, .001, 1);
}

static bool valid_car(const struct zchassis_car *c)
{
    return c && geometry(c->wheelbase, c->track) && within(c->mass, 100, 50000)
        && within(c->radius, .1, 2) && within(c->cg_height, 0, 5)
        && valid_suspension(c) && within(c->drag, 0, 10)
        && within(c->downforce, 0, 10) && within(c->gear, .1, 50)
        && (unsigned)c->diff <= ZC_LOCKED;
}

static double magic(double x, double b, double c, double e)
{
    double u = b * x;
    return sin(c * atan(u - e * (u - atan(u))));
}

bool zchassis_tire_force(double kappa, double alpha, double fz,
                         enum zchassis_surface surface, struct zchassis_force *out)
{
    static const double grip[] = {1, .55, .65, .25};
    if (!out)
        return false;
    *out = (struct zchassis_force){0};
    if (!within(kappa, -1e6, 1e6) || !within(alpha, -3.15, 3.15)
        || !within(fz, 0, 2e6) || (unsigned)surface > ZC_ICE)
        return false;

    double limit = grip[surface] * fz;
    double peak = limit * clamp(1 - .06 * (fz / 4000 - 1), .65, 1.06);
    double x = peak * magic(kappa, 12, 1.9, .97);
    double y = peak * magic(alpha, 10, 1.4, .3);
    double norm = hypot(x, y);
    double scale = norm > limit ? limit / norm : 1;
    *out = (struct zchassis_force){x * scale, y * scale};
    return true;
}

static bool valid_road(const struct zchassis_road *road)
{
    if (!road)
        return false;
    for (int i = 0; i < 4; ++i)
        if (!within(road->compression[i], -10, 10) || !within(road->velocity[i], -100, 100))
            return false;
    return true;
}

bool zchassis_suspension_forces(const struct zchassis_car *c,
                                const struct zchassis_road *road,
                                double ax, double ay, double downforce, double out[4])
{
    if (!out)
        return false;
    for (int i = 0; i < 4; ++i)
        out[i] = 0;
    if (!valid_car(c) || !valid_road(road) || !within(ax, -100, 100)
        || !within(ay, -100, 100) || !within(downforce, 0, 1e6))
        return false;

    double total = c->mass * 9.81 + downforce;
    double longitudinal = c->mass * ax * c->cg_height / c->wheelbase;
    double lateral = c->mass * ay * c->cg_height / c->track;
    double bump[4], mean = 0;
    for (int i = 0; i < 4; ++i) {
        bump[i] = clamp(road->compression[i], -c->travel, c->travel);
        out[i] = c->spring * bump[i] + c->damping * road->velocity[i];
        mean += out[i] / 4;
    }
    /* Remove heave, then redistribute any wheel-lift deficit over contacts. */
    double sum = 0;
    for (int i = 0; i < 4; ++i) {
        double bar = c->bar[i / 2] * (bump[i] - bump[i ^ 1]);
        double transfer = (i < 2 ? -longitudinal : longitudinal)
                        + (i % 2 ? lateral : -lateral);
        out[i] = fmax(0, total / 4 + transfer / 2 + out[i] - mean + bar);
        sum += out[i];
    }
    for (int i = 0; i < 4; ++i)
        out[i] *= total / sum;
    return true;
}

bool zchassis_ackermann(double length, double track, double steer, struct zchassis_pair *out)
{
    if (!out)
        return false;
    *out = (struct zchassis_pair){0};
    if (!geometry(length, track) || !within(steer, -1.2, 1.2))
        return false;
    double t = tan(steer);
    double offset = track * t / (2 * length);
    if (fabs(offset) >= 1)
        return false;
    out->left = atan(t / (1 - offset));
    out->right = atan(t / (1 + offset));
    return true;
}

bool zchassis_diff_split(enum zchassis_diff type, double torque,
                         double left_speed, double right_speed, struct zchassis_pair *out)
{
    if (!out)
        return false;
    *out = (struct zchassis_pair){0};
    if ((unsigned)type > ZC_LOCKED || !within(torque, -1e6, 1e6)
        || !within(left_speed, -1e5, 1e5) || !within(right_speed, -1e5, 1e5))
        return false;
    double bias = 0;
    if (type == ZC_LIMITED)
        bias = clamp(12 * (right_speed - left_speed), -.3 * fabs(torque), .3 * fabs(torque));
    if (type == ZC_LOCKED)
        bias = 100 * (right_speed - left_speed);
    *out = (struct zchassis_pair){torque / 2 + bias, torque / 2 - bias};
    return true;
}

static bool valid_state(const struct zchassis_state *s)
{
    if (!s || !within(s->x, -1e10, 1e10) || !within(s->y, -1e10, 1e10)
        || !within(s->heading, -1e6, 1e6) || !within(s->vx, -300, 300)
        || !within(s->vy, -300, 300) || !within(s->yaw_rate, -50, 50))
        return false;
    return true;
}

static bool valid_attitude(const struct zchassis_state *s)
{
    if (!within(s->ax, -100, 100) || !within(s->ay, -100, 100)
        || !within(s->pitch, -10, 10) || !within(s->roll, -10, 10)
        || !within(s->pitch_rate, -100, 100) || !within(s->roll_rate, -100, 100))
        return false;
    return true;
}

static bool valid_wheels(const struct zchassis_state *s)
{
    for (int i = 0; i < 4; ++i)
        if (!within(s->omega[i], -1e5, 1e5) || !within(s->rotor[i], -100, 3000)
            || !within(s->slip[i], -1e6, 1e6) || !within(s->load[i], 0, 2e6)
            || !within(s->brake_torque[i], 0, 5000))
            return false;
    return within(s->aero_load, 0, 1e6);
}

static struct zchassis_pair drive(const struct zchassis_car *c, double throttle,
                                  const struct zchassis_state *s)
{
    double rpm = fabs(s->omega[2] + s->omega[3]) * .5 * c->gear * 9.549296586;
    double relative = (rpm - 4000) / 4000;
    double torque = throttle * c->gear * 340 * fmax(0, 1 - .6 * relative * relative);
    struct zchassis_pair split;
    zchassis_diff_split(c->diff, torque, s->omega[2], s->omega[3], &split);
    return split;
}

/* Wheel-frame speed, angle and torque. Solve the tire reaction implicitly
 * so low-speed rolling remains stable as the slip denominator shrinks. */
struct wheel {
    double u, alpha, drive, dt, radius, load;
    double x, y, ca, sa, brake;
    enum zchassis_surface surface;
};

static double reaction(const struct wheel *w, double omega, struct zchassis_force *f)
{
    double slip = (omega * w->radius - w->u) / fmax(1, fabs(w->u));
    zchassis_tire_force(slip, w->alpha, w->load, w->surface, f);
    return w->radius * f->fx;
}

static const double inertia_wheel = 1.4;

static void prepare(struct wheel *w, const struct zchassis_car *c,
                    const struct zchassis_input *in, const struct zchassis_state *s,
                    int i, double angle)
{
    w->x = (i < 2 ? .5 : -.5) * c->wheelbase;
    w->y = (i % 2 ? -.5 : .5) * c->track;
    w->ca = cos(angle);
    w->sa = sin(angle);
    w->radius = c->radius;
    w->load = s->load[i];
    w->surface = in->surface;
    double u = s->vx - w->y * s->yaw_rate, v = s->vy + w->x * s->yaw_rate;
    w->u = u * w->ca + v * w->sa;
    w->alpha = atan2(u * w->sa - v * w->ca, fmax(1, fabs(w->u)));

    /* Pressure required for 11% braking slip, including wheel momentum. */
    double fade = clamp(1 - (s->rotor[i] - 350) / 500, .25, 1);
    double target = .89 * w->u / w->radius;
    double direction = w->u < 0 ? -1 : 1;
    struct zchassis_force f;
    double demand = w->drive - reaction(w, target, &f)
                  + (s->omega[i] - target) * inertia_wheel / w->dt;
    w->brake = direction * clamp(demand * direction, 0, 3000 * in->brake * fade);
}

/* One free wheel or two rear wheels constrained to a common axle speed.
 * The friction bound brackets the implicit angular momentum equation. */
static double solve(const struct wheel *w, const double *old, int count)
{
    double factor = w->dt / (inertia_wheel * count);
    double free_spin = 0, range = 0;
    for (int i = 0; i < count; ++i) {
        free_spin += old[i] / count + (w[i].drive - w[i].brake) * factor;
        range += w[i].load * w[i].radius * factor;
    }
    double lo = free_spin - range, hi = free_spin + range;
    for (int j = 0; j < 32; ++j) {
        double mid = (lo + hi) / 2, torque = 0;
        struct zchassis_force f;
        for (int i = 0; i < count; ++i)
            torque += reaction(w + i, mid, &f);
        double residual = mid + torque * factor - free_spin;
        if (residual == 0)
            return mid;
        if (residual < 0)
            lo = mid;
        else
            hi = mid;
    }
    return (lo + hi) / 2;
}

struct resultant { double x, y, moment; };

static void contact(const struct wheel *w, struct zchassis_state *s, int i,
                    double omega, struct resultant *sum)
{
    double power = fabs(w->brake * (s->omega[i] + omega)) / 2;
    s->rotor[i] += w->dt * (power / 3200 - (s->rotor[i] - 20) / 120);
    s->omega[i] = omega;
    s->slip[i] = (omega * w->radius - w->u) / fmax(1, fabs(w->u));
    s->brake_torque[i] = fabs(w->brake);
    struct zchassis_force f;
    reaction(w, omega, &f);
    double fx = w->ca * f.fx - w->sa * f.fy, fy = w->sa * f.fx + w->ca * f.fy;
    sum->x += fx;
    sum->y += fy;
    sum->moment += w->x * fy - w->y * fx;
}

static void integrate(const struct zchassis_car *c, struct zchassis_state *s,
                      struct resultant sum, double dt)
{
    double u = s->vx, v = s->vy;
    double inertia = c->mass * (c->wheelbase * c->wheelbase + c->track * c->track) / 6;
    s->ax = sum.x / c->mass;
    s->ay = sum.y / c->mass;
    s->vx += dt * (s->ax + v * s->yaw_rate);
    s->vy += dt * (s->ay - u * s->yaw_rate);
    s->yaw_rate += dt * sum.moment / inertia;
    s->pitch_rate += dt * (s->ax * c->cg_height - 14 * s->pitch_rate - 100 * s->pitch);
    s->roll_rate += dt * (s->ay * c->cg_height - 12 * s->roll_rate - 80 * s->roll);
    s->pitch += dt * s->pitch_rate;
    s->roll += dt * s->roll_rate;
    s->heading += dt * s->yaw_rate;
    double ca = cos(s->heading), sa = sin(s->heading);
    s->x += dt * ((u + s->vx) * ca - (v + s->vy) * sa) / 2;
    s->y += dt * ((u + s->vx) * sa + (v + s->vy) * ca) / 2;
}

static bool stopped(const struct zchassis_input *in, const struct zchassis_state *s)
{
    return in->brake > 0 && in->throttle == 0 && hypot(s->vx, s->vy) < .025
        && fabs(s->yaw_rate) < .01;
}

static bool advance(const struct zchassis_car *c, const struct zchassis_input *in,
                    struct zchassis_state *s, double dt)
{
    struct zchassis_pair angles;
    if (!zchassis_ackermann(c->wheelbase, c->track, in->steer, &angles))
        return false;
    double speed = hypot(s->vx, s->vy);
    s->aero_load = c->downforce * speed * speed;
    if (!zchassis_suspension_forces(c, &in->road, s->ax, s->ay, s->aero_load, s->load))
        return false;
    struct zchassis_pair axle = drive(c, in->throttle, s);
    struct resultant sum = {-c->drag * speed * s->vx, -c->drag * speed * s->vy, 0};
    struct wheel wheels[4] = {0};
    double angle[] = {angles.left, angles.right, 0, 0};
    double torque[] = {0, 0, axle.left, axle.right};
    for (int i = 0; i < 4; ++i) {
        wheels[i].drive = torque[i];
        wheels[i].dt = dt;
        prepare(&wheels[i], c, in, s, i, angle[i]);
    }
    for (int i = 0; i < 4;) {
        int count = (i == 2 && c->diff == ZC_LOCKED) ? 2 : 1;
        double omega = solve(wheels + i, s->omega + i, count);
        for (int j = i; j < i + count; ++j)
            contact(wheels + j, s, j, omega, &sum);
        i += count;
    }
    integrate(c, s, sum, dt);
    if (stopped(in, s)) {
        s->vx = s->vy = s->yaw_rate = 0;
        for (int i = 0; i < 4; ++i)
            s->omega[i] = 0;
    }
    return valid_state(s) && valid_attitude(s) && valid_wheels(s);
}

bool zchassis_step(const struct zchassis_car *c, const struct zchassis_input *in,
                   const struct zchassis_state *state, double dt, struct zchassis_state *out)
{
    if (!out)
        return false;
    struct zchassis_state next = {0};
    if (state)
        next = *state;
    *out = (struct zchassis_state){0};
    if (!valid_car(c) || !in || !state || !valid_state(&next) || !valid_attitude(&next) || !valid_wheels(&next)
        || !within(dt, .000001, .05) || !within(in->throttle, 0, 1)
        || !within(in->brake, 0, 1) || (unsigned)in->surface > ZC_ICE)
        return false;
    int steps = (int)ceil(dt / .002);
    for (int j = 0; j < steps; ++j)
        if (!advance(c, in, &next, dt / steps))
            return false;
    *out = next;
    return true;
}
