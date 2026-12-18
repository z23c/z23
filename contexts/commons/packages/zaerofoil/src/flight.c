/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaerofoil/zaerofoil.h"
#include <math.h>

static za_vec add(za_vec a, double t, za_vec b)
{
    return (za_vec){a.x + t * b.x, a.y + t * b.y, a.z + t * b.z};
}

static za_vec cross(za_vec a, za_vec b)
{
    return (za_vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                    a.x * b.y - a.y * b.x};
}

static za_vec rotate(za_quat q, za_vec v)
{
    za_vec axis = {q.x, q.y, q.z};
    za_vec t = cross(axis, v);
    return add(add(v, 2 * q.w, t), 2, cross(axis, t));
}

static bool normalize(za_quat *q)
{
    double length = hypot(hypot(q->w, q->x), hypot(q->y, q->z));
    if (!(length > 1e-12 && length < 1e12)) return false;
    q->w /= length;
    q->x /= length;
    q->y /= length;
    q->z /= length;
    return true;
}

static bool derivative(za_state s, const za_control *c, za_state *d)
{
    za_load load;
    za_quat q = s.attitude;
    if (!normalize(&q) || !za_loads(&s, c, &load)) return false;
    za_vec w = s.rates, v = s.velocity;
    d->position = rotate(q, v);
    za_quat inverse = {q.w, -q.x, -q.y, -q.z};
    za_vec g = rotate(inverse, (za_vec){0, 0, ZA_G});
    d->velocity = add(add(g, 1 / ZA_MASS, load.force), -1, cross(w, v));
    const za_vec inertia = {1300, 1800, 2600};
    za_vec momentum = {inertia.x * w.x, inertia.y * w.y, inertia.z * w.z};
    za_vec m = add(load.moment, -1, cross(w, momentum));
    d->rates = (za_vec){m.x / inertia.x, m.y / inertia.y, m.z / inertia.z};
    d->attitude = (za_quat){
        -0.5 * (q.x * w.x + q.y * w.y + q.z * w.z),
         0.5 * (q.w * w.x + q.y * w.z - q.z * w.y),
         0.5 * (q.w * w.y + q.z * w.x - q.x * w.z),
         0.5 * (q.w * w.z + q.x * w.y - q.y * w.x)};
    return true;
}

static za_state advance(za_state s, double dt, za_state d)
{
    s.position = add(s.position, dt, d.position);
    s.velocity = add(s.velocity, dt, d.velocity);
    s.rates = add(s.rates, dt, d.rates);
    s.attitude.w += dt * d.attitude.w;
    s.attitude.x += dt * d.attitude.x;
    s.attitude.y += dt * d.attitude.y;
    s.attitude.z += dt * d.attitude.z;
    return s;
}

static bool location(za_vec p)
{
    return fabs(p.x) <= 1e12 && fabs(p.y) <= 1e12 && p.z <= 0 && p.z >= -20000;
}

bool za_step(const za_state *state, const za_control *control, double dt, za_state *out)
{
    if (!state || !control || !out || !(dt > 0 && dt <= 0.05)) return false;
    za_state s = *state, a, b, c, d;
    if (!location(s.position) || !normalize(&s.attitude)) return false;
    if (!derivative(s, control, &a) ||
        !derivative(advance(s, dt / 2, a), control, &b) ||
        !derivative(advance(s, dt / 2, b), control, &c) ||
        !derivative(advance(s, dt, c), control, &d)) return false;
    s = advance(advance(s, dt / 6, a), dt / 3, b);
    s = advance(advance(s, dt / 3, c), dt / 6, d);
    za_load check;
    if (!normalize(&s.attitude) || !location(s.position) ||
        !za_loads(&s, control, &check)) return false;
    *out = s;
    return true;
}

static za_solution level(double speed, double h, za_vec x)
{
    za_solution point = {0};
    point.alpha = x.x;
    point.state.position.z = -h;
    point.state.velocity = (za_vec){speed * cos(x.x), 0, speed * sin(x.x)};
    point.state.attitude = (za_quat){cos(x.x / 2), 0, sin(x.x / 2), 0};
    point.control = (za_control){.elevator = x.y, .throttle = x.z, .thrust_max = 4000};
    return point;
}

static bool residual(double speed, double h, za_vec x, za_vec *r)
{
    za_solution p = level(speed, h, x);
    za_load f;
    if (!za_loads(&p.state, &p.control, &f)) return false;
    *r = (za_vec){f.force.x - ZA_MASS * ZA_G * sin(x.x),
                  f.force.z + ZA_MASS * ZA_G * cos(x.x), f.moment.y};
    return true;
}

/* The third Jacobian column is (4000, 0, 0). Solve the normal force
   and pitch rows first, then back substitute for the thrust increment. */
static bool correction(double speed, double h, za_vec x, za_vec r, za_vec *dx)
{
    const double eps = 1e-6;
    za_vec a, b;
    if (!residual(speed, h, add(x, eps, (za_vec){1,0,0}), &a) ||
        !residual(speed, h, add(x, eps, (za_vec){0,1,0}), &b)) return false;
    a = add(a, -1, r);
    b = add(b, -1, r);
    double det = a.y * b.z - a.z * b.y;
    if (fabs(det) < 1e-14) return false;
    double da = (b.y * r.z - b.z * r.y) / det;
    double de = (a.z * r.y - a.y * r.z) / det;
    *dx = (za_vec){da * eps, de * eps, -(r.x + a.x * da + b.x * de) / 4000};
    return true;
}

bool za_trim(double speed, double altitude, za_solution *out)
{
    za_air air;
    if (!out || !za_atmosphere(altitude, &air) ||
        !(speed > 0 && speed < 0.8 * air.sound)) return false;
    za_vec x = {0.08, -0.1, 0.3};
    for (int i = 0; i < 24; ++i) {
        za_vec r, dx;
        if (!residual(speed, altitude, x, &r)) return false;
        if (hypot(hypot(r.x, r.y), r.z) < 1e-9) {
            *out = level(speed, altitude, x);
            return true;
        }
        if (!correction(speed, altitude, x, r, &dx)) return false;
        x = add(x, 1, dx);
        x.z = fmax(0, fmin(1, x.z));
        if (!(fabs(x.x) <= ZA_PI / 12)) return false;
    }
    return false;
}
