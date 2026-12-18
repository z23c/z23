/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmuscle/zmuscle.h"

#include <math.h>
#include <stdint.h>

static bool positive(double x)
{
    return isfinite(x) && x > 0.0;
}

static bool unit(double x)
{
    return x >= 0.0 && x <= 1.0;
}

double zmuscle_active(double length_ratio)
{
    if (!positive(length_ratio)) return NAN;
    double d = fabs(length_ratio - 1.0);
    if (d >= 0.6) return 0.0;
    double x = d / 0.25;
    double t = fmin(1.0, (0.6 - d) / 0.1);
    return exp(-x * x) * (t * t * (3.0 - 2.0 * t));
}

double zmuscle_passive(double length_ratio)
{
    if (!positive(length_ratio) || length_ratio > 100.0) return NAN;
    if (length_ratio <= 1.0) return 0.0;
    return expm1(4.0 * (length_ratio - 1.0) / 0.6) / expm1(4.0);
}

double zmuscle_velocity(double speed_ratio, double eccentric_limit)
{
    if (!isfinite(speed_ratio) || !isfinite(eccentric_limit) || eccentric_limit <= 1.0)
        return NAN;
    if (speed_ratio <= -1.0) return 0.0;
    if (speed_ratio <= 0.0) return (1.0 + speed_ratio) / (1.0 - 4.0 * speed_ratio);
    double half_speed = (eccentric_limit - 1.0) / 5.0;
    return 1.0 + (eccentric_limit - 1.0) * (1.0 / (1.0 + half_speed / speed_ratio));
}

double zmuscle_activate(double activation, double excitation, double dt,
                        double tau_act, double tau_deact)
{
    if (!unit(activation) || !unit(excitation) || !isfinite(dt) || dt < 0.0 ||
        !positive(tau_act) || !positive(tau_deact) || tau_act >= tau_deact)
        return NAN;
    double tau = excitation > activation ? tau_act : tau_deact;
    double fraction = dt / 40.0 >= tau ? 1.0 : -expm1(-dt / tau);
    if (fraction == 1.0) return excitation;
    return activation + (excitation - activation) * fraction;
}

static bool geometry(const zmuscle_fiber *f, zmuscle_result *r)
{
    if (!positive(f->optimal_length) || !positive(f->length) ||
        !positive(f->radius_a) || !positive(f->radius_b) ||
        !(f->resting_angle >= 0.0 && f->resting_angle < 1.5707963267948966))
        return false;
    double ratio = f->length / f->optimal_length;
    if (!positive(ratio)) return false;
    double sine = sin(f->resting_angle) / ratio;
    if (sine >= 1.0) return false;
    r->angle = asin(sine);
    double scale = sqrt(f->optimal_length / f->length);
    r->radius_a = f->radius_a * scale;
    r->radius_b = f->radius_b * scale;
    return positive(r->radius_a) && positive(r->radius_b);
}

static bool evaluate(const zmuscle_fiber *f, double dt, zmuscle_result *r)
{
    if (!positive(f->max_force) || !positive(f->max_speed) ||
        !isfinite(f->moment_arm) || !geometry(f, r)) return false;
    r->activation = zmuscle_activate(f->activation, f->excitation, dt,
                                    f->tau_act, f->tau_deact);
    double ratio = f->length / f->optimal_length;
    double velocity = zmuscle_velocity(f->velocity / f->max_speed, f->eccentric_limit);
    double active = r->activation * zmuscle_active(ratio) * velocity;
    r->muscle_force = f->max_force * (active + zmuscle_passive(ratio));
    r->tendon_force = r->muscle_force * cos(r->angle);
    r->torque = r->tendon_force * f->moment_arm;
    return isfinite(r->muscle_force) && isfinite(r->torque);
}

static bool overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}

static bool buffers(const zmuscle_fiber *f, size_t count, zmuscle_result *r,
                    size_t capacity, zmuscle_joint *j)
{
    if (!f || !r || !j || !count || count > capacity ||
        count > SIZE_MAX / sizeof *f || capacity > SIZE_MAX / sizeof *r)
        return false;
    size_t n = count * sizeof *f, m = count * sizeof *r;
    return !overlap(f, n, r, m) && !overlap(f, n, j, sizeof *j) &&
           !overlap(r, m, j, sizeof *j);
}

bool zmuscle_step(const zmuscle_fiber *fibers, size_t count, double dt,
                  zmuscle_result *results, size_t capacity, zmuscle_joint *joint)
{
    if (!buffers(fibers, count, results, capacity, joint) || !positive(joint->inertia))
        return false;
    double torque = joint->external_torque;
    for (size_t i = 0; i < count; ++i) {
        zmuscle_result sample;
        if (!evaluate(&fibers[i], dt, &sample)) return false;
        torque += sample.torque;
    }
    double speed = joint->speed + dt * (torque / joint->inertia);
    double angle = joint->angle + dt * speed;
    if (!isfinite(speed) || !isfinite(angle)) return false;

    /* Validate the entire step before writing any caller state. */
    for (size_t i = 0; i < count; ++i)
        evaluate(&fibers[i], dt, &results[i]);
    joint->speed = speed;
    joint->angle = angle;
    return true;
}
