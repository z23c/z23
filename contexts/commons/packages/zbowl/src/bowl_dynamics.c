// SPDX-License-Identifier: Apache-2.0
#include "zbowl_internal.h"

static zb_quat product(zb_quat a, zb_quat b)
{
    zb_vec v = add(scale(b.v, a.w), scale(a.v, b.w));
    return (zb_quat){a.w * b.w - dot(a.v, b.v), add(v, cross(a.v, b.v))};
}

static zb_quat unit(zb_quat q)
{
    double k = 1 / hypot(q.w, norm(q.v));
    return (zb_quat){q.w * k, scale(q.v, k)};
}

static zb_vec rotate(zb_quat q, zb_vec v)
{
    zb_vec t = scale(cross(q.v, v), 2);
    return add(v, add(scale(t, q.w), cross(q.v, t)));
}

static zb_vec body(zb_quat q, zb_vec v)
{
    return rotate((zb_quat){q.w, scale(q.v, -1)}, v);
}

double zbowl_energy(const zb_ball *b, const zb_state *s)
{
    if (!zb_valid_ball(b) || !zb_valid_state(s))
        return NAN;
    return 0.5 * dot(s->omega, mul(b->inertia, s->omega));
}

double zbowl_momentum(const zb_ball *b, const zb_state *s)
{
    if (!zb_valid_ball(b) || !zb_valid_state(s))
        return NAN;
    return norm(mul(b->inertia, s->omega));
}

static zb_vec arm(const zb_ball *b, const zb_state *s)
{
    return add((zb_vec){0, -b->radius, 0}, rotate(s->orientation, scale(b->com, -1)));
}

static zb_vec slip(const zb_state *s, zb_vec r)
{
    zb_vec v = add(s->velocity, cross(rotate(s->orientation, s->omega), r));
    v.y = 0;
    return v;
}

double zbowl_slip(const zb_ball *b, const zb_state *s)
{
    if (!zb_valid_ball(b) || !zb_valid_state(s))
        return NAN;
    return norm(slip(s, arm(b, s)));
}

// Match the midpoint momentum update with its inverse frame rotation.
// The midpoint cross product is orthogonal to both energy gradients.
static bool spin(const zb_ball *b, zb_state *s, zb_vec torque, double dt)
{
    zb_vec initial = s->omega, next = initial, mid = initial;
    for (int i = 0; i < 32; ++i) {
        mid = scale(add(initial, next), 0.5);
        zb_vec gyro = cross(mul(b->inertia, mid), mid);
        zb_vec trial = add(initial, scale(mul(b->inverse, add(gyro, torque)), dt));
        double error = norm(add(trial, scale(next, -1)));
        next = trial;
        if (error <= 2e-15 * (1 + norm(mid)))
            break;
        if (i == 31)
            return false;
    }
    zb_quat dq = unit((zb_quat){1, scale(mid, dt / 2)});
    s->orientation = unit(product(s->orientation, dq));
    s->omega = next;
    // Angular travel of the body spin pole due to free precession only.
    if (b->differential > 0 && norm(mid) > 0) {
        zb_vec rate = mul(b->inverse, cross(mul(b->inertia, mid), mid));
        s->flare += dt * norm(cross(mid, rate)) / dot(mid, mid);
    }
    return true;
}

// Cap sliding impulse at the effective mass needed to stop tangential slip.
static void contact(const zb_ball *b, zb_state *s, double mu, double dt)
{
    zb_vec r = arm(b, s), v = slip(s, r);
    double speed = norm(v);
    if (speed < 1e-14)
        return;
    zb_vec n = scale(v, -1 / speed);
    zb_vec lever = body(s->orientation, cross(r, n));
    zb_vec dw = mul(b->inverse, lever);
    double impulse = fmin(mu * b->mass * 9.80665 * dt, speed / (1 / b->mass + dot(lever, dw)));
    s->velocity = add(s->velocity, scale(n, impulse / b->mass));
    s->omega = add(s->omega, scale(dw, impulse));
}

static int latitude(zb_state *s, zb_vec omega)
{
    if (norm(s->pole) == 0 && norm(omega) > 1e-12)
        s->pole = scale(omega, 1 / norm(omega));
    zb_vec down = body(s->orientation, (zb_vec){0, -1, 0});
    double u = dot(down, s->pole);
    return (int)fmin(32, fmax(0, 16.5 + 16 * u));
}

bool zbowl_step(const zb_ball *b, zb_state *s, zb_lane *lane, zb_vec force, zb_vec torque,
                double dt)
{
    if (!zb_valid_ball(b) || !zb_valid_state(s) || !valid(force) || !valid(torque))
        return false;
    if (!(dt > 0 && isfinite(dt)))
        return false;
    zb_state t = *s;
    if (!spin(b, &t, torque, dt))
        return false;
    t.velocity = add(t.velocity, scale(force, dt / b->mass));
    int ring = 0;
    zb_vec point = {0};
    if (lane) {
        point = add(s->position, arm(b, &t));
        ring = latitude(&t, s->omega);
        double film = zbowl_oil(lane, point.x, point.z);
        double mu = zbowl_mu(1 - (1 - film) * exp(-0.15 * t.rings[ring]));
        if (!isfinite(mu))
            return false;
        contact(b, &t, mu, dt);
        t.velocity.y = 0;
    }
    t.position = add(t.position, scale(add(s->velocity, t.velocity), dt / 2));
    if (!zb_valid_state(&t))
        return false;
    if (lane)
        zb_transfer(lane, &t, point, ring, dt);
    *s = t;
    return true;
}
