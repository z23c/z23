/* SPDX-License-Identifier: Apache-2.0 */
#include "dynamics.h"
#include <math.h>

struct patch {
    double u, alpha, radius, load;
    enum zchassis_surface surface;
    struct zchassis_tread tread;
    double x, y, ca, sa, lateral;
};

static double slip(const struct patch *p, double omega)
{
    return (omega * p->radius - p->u) / fmax(1, fabs(p->u));
}

static double reaction(const struct patch *p, double omega)
{
    struct zchassis_contact f;
    zchassis_combined(slip(p, omega), p->alpha, p->load, p->surface, p->tread, &f);
    return p->radius * f.fx;
}

/* Required shaft torque at a given next wheel speed, inertia 1.4 kg m². */
static double demand(const struct patch *p, double old, double next, double dt)
{
    return (next - old) * 1.4 / dt + reaction(p, next);
}

static double traction(const struct patch *p, double old, double drive, double dt)
{
    double target = (p->u + copysign(ZC_PEAK_SLIP * fmax(1, fabs(p->u)), drive)) / p->radius;
    double limit = demand(p, old, target, dt);
    return drive > 0 ? fmin(drive, fmax(0, limit)) : fmax(drive, fmin(0, limit));
}

static double brake_request(const struct zchassis_coupe *c, const struct zchassis_input *in,
                            const struct zchassis_state *s, int i)
{
    double pressure = in->brake;
    if (c->esc && fabs(s->vx) > 2) {
        double error = s->vx * tan(in->steer) / c->car.wheelbase - s->yaw_rate;
        double side = i % 2 ? -1 : 1;
        pressure += fmax(0, side * copysign(1, s->vx) * error - .04) * .8;
    }
    double fade = fmax(.25, fmin(1, 1 - (s->rotor[i] - 350) / 500));
    return 3000 * fmin(1, pressure) * fade;
}

static double wheel_speed(const struct patch *p, double old, double torque, double dt)
{
    double free_spin = old + dt * torque / 1.4;
    double span = 1.2 * p->load * p->radius * dt / 1.4;
    double lo = free_spin - span, hi = free_spin + span;
    for (int j = 0; j < 36; ++j) {
        double mid = (lo + hi) / 2;
        if (demand(p, old, mid, dt) < torque)
            lo = mid;
        else
            hi = mid;
    }
    return (lo + hi) / 2;
}

static double control(const struct zchassis_coupe *c, const struct zchassis_input *in,
                      struct zchassis_motion *s, const struct patch *p, int i, double dt)
{
    double old = s->body.omega[i], drive = s->drive[i];
    if (c->tcs && drive * p->u >= 0)
        drive = traction(p, old, drive, dt);
    s->drive[i] = drive;
    double target = c->abs_enabled ? (1 - ZC_PEAK_SLIP) * p->u / p->radius : 0;
    double required = drive - demand(p, old, target, dt);
    double pressure = brake_request(c, in, &s->body, i);
    double direction = copysign(1, p->u);
    double brake = fmin(pressure, fmax(0, required * direction));
    s->body.brake_torque[i] = brake;
    if (brake > 0 && brake == fabs(required))
        return target;
    return wheel_speed(p, old, drive - direction * brake, dt);
}

struct forces { double x, y, yaw; };

static struct patch prepare(const struct zchassis_coupe *c, const struct zchassis_input *in,
                            const struct zchassis_motion *s, int i, double angle)
{
    const struct zchassis_state *b = &s->body;
    double x = (i < 2 ? .5 : -.5) * c->car.wheelbase;
    double y = (i % 2 ? -.5 : .5) * c->car.track;
    double u = b->vx - y * b->yaw_rate, v = b->vy + x * b->yaw_rate;
    double ca = cos(angle), sa = sin(angle), forward = u * ca + v * sa;
    double lateral = u * sa - v * ca;
    return (struct patch){forward, atan2(lateral, fmax(1, fabs(forward))),
                          c->car.radius, b->load[i], in->surface, s->tread[i],
                          x, y, ca, sa, lateral};
}

/* Preserve combined angular momentum while constraining both speeds. */
static double locked_speed(const struct patch p[2], const double old[2],
                           const double free_wheel[2], double dt)
{
    double torque = demand(p, old[0], free_wheel[0], dt)
                  + demand(p + 1, old[1], free_wheel[1], dt);
    double lo = fmin(free_wheel[0], free_wheel[1]);
    double hi = fmax(free_wheel[0], free_wheel[1]);
    for (int j = 0; j < 36; ++j) {
        double mid = (lo + hi) / 2;
        if (demand(p, old[0], mid, dt) + demand(p + 1, old[1], mid, dt) < torque)
            lo = mid;
        else
            hi = mid;
    }
    return (lo + hi) / 2;
}

static void contact(struct zchassis_motion *s, int i, struct patch p, double omega,
                    double dt, struct forces *sum)
{
    struct zchassis_state *b = &s->body;
    double power = b->brake_torque[i] * fabs(b->omega[i] + omega) / 2;
    b->rotor[i] += dt * (power / 3200 - (b->rotor[i] - 20) / 120);
    b->omega[i] = omega;
    b->slip[i] = slip(&p, omega);
    struct zchassis_contact f;
    zchassis_combined(b->slip[i], p.alpha, p.load, p.surface, p.tread, &f);
    double heat = fabs(f.fx * (omega * p.radius - p.u)) + fabs(f.fy * p.lateral);
    s->tread[i].temperature += dt * (heat / 12000 - (p.tread.temperature - 20) / 150);
    s->tread[i].wear = fmin(1, p.tread.wear + heat * dt / 2e8);
    s->mz[i] = f.mz;
    double fx = p.ca * f.fx - p.sa * f.fy, fy = p.sa * f.fx + p.ca * f.fy;
    sum->x += fx;
    sum->y += fy;
    sum->yaw += p.x * fy - p.y * fx + f.mz;
}

static void integrate(const struct zchassis_car *c, struct zchassis_state *s,
                      struct forces sum, double dt)
{
    double u = s->vx, v = s->vy;
    s->ax = sum.x / c->mass;
    s->ay = sum.y / c->mass;
    s->vx += dt * (s->ax + v * s->yaw_rate);
    s->vy += dt * (s->ay - u * s->yaw_rate);
    s->yaw_rate += dt * 6 * sum.yaw / (c->mass * (c->wheelbase * c->wheelbase + c->track * c->track));
    s->heading += dt * s->yaw_rate;
    double ca = cos(s->heading), sa = sin(s->heading);
    s->x += dt * ((u + s->vx) * ca - (v + s->vy) * sa) / 2;
    s->y += dt * ((u + s->vx) * sa + (v + s->vy) * ca) / 2;
}

static bool advance(const struct zchassis_coupe *c, const struct zchassis_controls *input,
                    struct zchassis_motion *s, const double angle[4], double dt)
{
    struct zchassis_state *b = &s->body;
    double speed = hypot(b->vx, b->vy);
    b->aero_load = c->car.downforce * speed * speed;
    if (!zc_links(&c->car, &input->pedals.road, b, dt) || !zc_transmit(c, input, s, dt))
        return false;
    struct forces sum = {-c->car.drag * speed * b->vx, -c->car.drag * speed * b->vy, 0};
    struct patch p[4];
    double omega[4];
    for (int i = 0; i < 4; ++i) {
        p[i] = prepare(c, &input->pedals, s, i, angle[i]);
        omega[i] = control(c, &input->pedals, s, &p[i], i, dt);
    }
    if (c->car.diff == ZC_LOCKED) {
        if (c->layout != ZC_RWD)
            omega[0] = omega[1] = locked_speed(p, b->omega, omega, dt);
        if (c->layout != ZC_FWD)
            omega[2] = omega[3] = locked_speed(p + 2, b->omega + 2, omega + 2, dt);
    }
    for (int i = 0; i < 4; ++i)
        contact(s, i, p[i], omega[i], dt, &sum);
    integrate(&c->car, b, sum, dt);
    if (input->pedals.brake > 0 && input->pedals.throttle == 0 && speed < .025
        && fabs(b->yaw_rate) < .01) {
        b->vx = b->vy = b->yaw_rate = 0;
        for (int i = 0; i < 4; ++i)
            b->omega[i] = b->slip[i] = 0;
    }
    return fabs(b->vx) <= 300 && fabs(b->vy) <= 300 && fabs(b->yaw_rate) <= 50;
}

static bool body_valid(const struct zchassis_state *b)
{
    return isfinite(b->x) && isfinite(b->y) && isfinite(b->heading)
        && fabs(b->vx) <= 300 && fabs(b->vy) <= 300 && fabs(b->yaw_rate) <= 50
        && fabs(b->pitch) < 2 && fabs(b->roll) < 2 && fabs(b->pitch_rate) < 100
        && fabs(b->roll_rate) < 100 && fabs(b->ax) <= 100 && fabs(b->ay) <= 100;
}

static bool valid(const struct zchassis_motion *s)
{
    if (!body_valid(&s->body) || !(s->gear >= -1 && s->gear <= 6 && s->engagement >= 0 && s->engagement <= 1
          && isfinite(s->rpm)))
        return false;
    for (int i = 0; i < 4; ++i)
        if (!(fabs(s->body.omega[i]) <= 1e5 && s->tread[i].wear >= 0 && s->tread[i].wear <= 1
              && fabs(s->tread[i].temperature) <= 2000 && fabs(s->body.rotor[i]) <= 3000))
            return false;
    return true;
}

static bool controls(const struct zchassis_controls *in)
{
    const struct zchassis_input *p = &in->pedals;
    return in->shift >= -1 && in->shift <= 1 && in->clutch_pedal >= 0 && in->clutch_pedal <= 1
        && p->throttle >= 0 && p->throttle <= 1 && p->brake >= 0 && p->brake <= 1
        && (unsigned)p->surface <= ZC_ICE;
}

static bool rates(const struct zchassis_car *c)
{
    return c->bar[0] >= 0 && c->bar[1] >= 0 && c->bar[0] <= 1e6 && c->bar[1] <= 1e6
        && c->downforce >= 0 && c->downforce <= 10 && c->drag >= 0 && c->drag <= 10;
}

static bool chassis(const struct zchassis_car *c)
{
    return c->travel > 0 && c->travel <= 1 && c->radius >= .1 && c->radius <= 2
        && c->mass >= 100 && c->mass <= 50000 && c->spring >= 0 && c->spring <= 1e6
        && c->damping >= 0 && c->damping <= 1e5 && rates(c)
        && c->cg_height >= 0 && c->cg_height <= 5;
}

static void paddle(const struct zchassis_coupe *c, struct zchassis_motion *s, int shift)
{
    if (!c->automatic && shift && s->gear + shift >= -1 && s->gear + shift <= 6) {
        s->gear += shift;
        s->engagement = 0;
    }
}

bool zchassis_run(const struct zchassis_coupe *c, const struct zchassis_controls *in,
                  const struct zchassis_motion *state, double dt, struct zchassis_motion *out)
{
    if (!out)
        return false;
    struct zchassis_motion s = {0};
    if (state)
        s = *state;
    *out = (struct zchassis_motion){0};
    if (!c || !in || !state || !valid(&s) || !(dt >= .000001 && dt <= .05)
        || !controls(in) || !chassis(&c->car))
        return false;
    struct zchassis_pair a;
    if (!zchassis_ackermann(c->car.wheelbase, c->car.track, in->pedals.steer, &a))
        return false;
    paddle(c, &s, in->shift);
    double angle[] = {a.left, a.right, 0, 0};
    int n = (int)ceil(dt / .001);
    for (int j = 0; j < n; ++j)
        if (!advance(c, in, &s, angle, dt / n))
            return false;
    if (!valid(&s))
        return false;
    *out = s;
    return true;
}
