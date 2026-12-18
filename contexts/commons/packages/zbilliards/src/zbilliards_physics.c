// SPDX-License-Identifier: Apache-2.0
#include "internal.h"

static bool valid(const struct zbil_shot_input *s) {
    return isfinite(s->aim_yaw_rad) && s->speed_mps > 0 && s->speed_mps <= 14 &&
           fabs(s->tip_offset_x) <= 1 && fabs(s->tip_offset_y) <= 1 && s->elevation_rad >= 0 &&
           s->elevation_rad <= 1.30 && s->cue_mass_kg >= .51 && s->cue_mass_kg <= .56 &&
           s->shaft_endmass_kg >= 0 && s->shaft_endmass_kg <= s->cue_mass_kg &&
           s->chalk_factor >= .5 && s->chalk_factor <= 1;
}

// Tip coordinates in the plane perpendicular to the shaft. The eccentric
// impulse sees inverse effective mass (1 + 5 b^2/2)/m for a solid sphere.
static void impulse(World *w, const struct zbil_shot_input *s, double offset) {
    Ball *b = w->balls;
    const Table *t = &w->table;
    double x = s->tip_offset_x, y = s->tip_offset_y;
    double c = cos(s->elevation_rad), d = sin(s->elevation_rad);
    double a = cos(s->aim_yaw_rad), h = sin(s->aim_yaw_rad);
    double forward[3] = {c * a, c * h, -d}, side[3] = {-h, a, 0}, up[3] = {d * a, d * h, c};
    double arm[3], dv[3], torque[3];
    double ratio = s->shaft_endmass_kg / t->mass;
    double skew = -ratio * x / ((1 + ratio) * sqrt(1 - offset * offset));
    w->report.squirt_rad = atan2(skew, c);
    double speed = 1.75 * s->speed_mps / (1 + t->mass / s->cue_mass_kg + 2.5 * offset * offset);
    for (int i = 0; i < 3; i++) {
        arm[i] = x * side[i] + y * up[i] - sqrt(1 - offset * offset) * forward[i];
        dv[i] = speed * (forward[i] + skew * side[i]);
        b->vel[i] = dv[i];
    }
    cross(torque, arm, dv);
    for (int i = 0; i < 3; i++)
        b->omega[i] = 2.5 * torque[i] / t->radius;
    b->vel[2] *= -t->e_slate;
}

bool zbil_strike(World *w, const struct zbil_shot_input *s) {
    if (w->in_progress || w->report.frame_over || w->awaiting_placement || w->balls[0].pocketed ||
        !valid(s))
        return false;
    double offset = hypot(s->tip_offset_x, s->tip_offset_y);
    w->report = (Report){.winner = UINT8_MAX, .miscue = offset > .52 * s->chalk_factor};
    w->rail_mask = 0;
    w->called_ball = s->called_ball;
    w->called_pocket = s->called_pocket;
    w->in_progress = true;
    if (!w->report.miscue)
        impulse(w, s, offset);
    return true;
}

static void rotate(Ball *b, double dt) {
    double rate = sqrt(dot(b->omega, b->omega));
    if (rate == 0)
        return;
    double half = .5 * rate * dt, scale = sin(half) / rate, c = cos(half);
    double *q = b->quat, v[3];
    cross(v, b->omega, q + 1);
    double scalar = c * q[0] - scale * dot(b->omega, q + 1);
    for (int i = 0; i < 3; i++)
        q[i + 1] = c * q[i + 1] + scale * (q[0] * b->omega[i] + v[i]);
    q[0] = scalar;
    double norm = sqrt(scalar * scalar + dot(q + 1, q + 1));
    for (int i = 0; i < 4; i++)
        q[i] /= norm;
}

static double drag(const Table *t, double x, double speed, double mu) {
    return 9.80665 * mu * (1 - t->nap_bias * x / speed);
}

static void roll(Ball *b, const Table *t, double dt) {
    double *v = b->vel, s = hypot(v[0], v[1]);
    if (s > 0) {
        double decay = drag(t, v[0], s, t->mu_roll);
        double time = fmin(dt, s / decay);
        double factor = fmax(0, 1 - decay * dt / s);
        for (int i = 0; i < 2; i++) {
            b->pos[i] += v[i] * time * (1 + factor) * .5;
            v[i] *= factor;
        }
    }
    b->omega[0] = -v[1] / t->radius;
    b->omega[1] = v[0] / t->radius;
    b->sliding = false;
}

static void cloth(Ball *b, const Table *t, double dt) {
    double *v = b->vel, *o = b->omega, r = t->radius;
    double u[2] = {v[0] - r * o[1], v[1] + r * o[0]};
    double s = hypot(u[0], u[1]);
    o[2] = copysign(fmax(0, fabs(o[2]) - dt * t->mu_spin * 9.80665 / r), o[2]);
    if (s > 1e-12) {
        // Friction changes slip 7/2 times as fast as center velocity.
        double a = drag(t, u[0], s, t->mu_slide), stop = s / (3.5 * a);
        double time = fmin(stop, dt);
        for (int i = 0; i < 2; i++) {
            double dv = -u[i] * a * time / s;
            b->pos[i] += (v[i] + .5 * dv) * time;
            v[i] += dv;
            o[1 - i] += (i == 0 ? -2.5 : 2.5) * dv / r;
        }
        if (stop > dt) {
            b->sliding = true;
            return;
        }
        dt -= time;
    }
    roll(b, t, dt);
}

static void advance(Ball *b, const Table *t, double dt) {
    double air = 0;
    if (b->pos[2] > 0 || b->vel[2] > 0) {
        double v = b->vel[2], g = 9.80665;
        double hit = (v + sqrt(v * v + 2 * g * b->pos[2])) / g;
        air = fmin(dt, hit);
        for (int i = 0; i < 3; i++)
            b->pos[i] += b->vel[i] * air;
        b->pos[2] = fmax(0, b->pos[2] - .5 * g * air * air);
        b->vel[2] -= g * air;
        b->sliding = false;
        if (hit <= dt) {
            b->pos[2] = 0;
            b->vel[2] *= -t->e_slate;
            if (b->vel[2] < .025)
                b->vel[2] = 0;
        }
    } else
        b->vel[2] = 0;
    if (air < dt && b->vel[2] == 0)
        cloth(b, t, dt - air);
    else
        for (int i = 0; i < 2; i++)
            b->pos[i] += b->vel[i] * (dt - air);
    rotate(b, dt);
}

static bool moving(const World *w) {
    for (int i = 0; i < w->ball_count; i++) {
        const Ball *b = w->balls + i;
        if (!b->pocketed &&
            (b->pos[2] > 0 || dot(b->vel, b->vel) > 0 || dot(b->omega, b->omega) > 0))
            return true;
    }
    return false;
}

bool zbil_step(World *w, double seconds) {
    if (!w->in_progress || !(seconds > 0 && seconds <= 60))
        return w->in_progress;
    int steps = (int)ceil(seconds * 1000);
    double dt = seconds / steps;
    for (int k = 0; k < steps; k++) {
        for (int i = 0; i < w->ball_count; i++)
            if (!w->balls[i].pocketed)
                advance(w->balls + i, &w->table, dt);
        zbil_contacts(w);
        if (!moving(w)) {
            zbil_resolve_shot(w);
            break;
        }
    }
    return w->in_progress;
}
