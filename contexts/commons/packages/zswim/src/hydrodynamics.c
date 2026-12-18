/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "swim_internal.h"

#include <math.h>

/* Integral of the circular cross section over a spherical cap, divided by
 * pi*r*r. The same factor cancels in the full capsule volume. */
static double cap_length(double h, double radius)
{
    double u = h / radius;
    return h * u * (1.0 - u / 3.0);
}

static double volume_length(const struct zchar_controller *c)
{
    return c->height - (2.0 / 3.0) * c->radius;
}

double zswim_immersion(const struct zchar_controller *c, double depth)
{
    double total = volume_length(c);
    if (depth <= 0.0)
        return 0.0;
    if (depth >= c->height)
        return 1.0;
    if (depth < c->radius)
        return cap_length(depth, c->radius) / total;
    if (depth > c->height - c->radius)
        return 1.0 - cap_length(c->height - depth, c->radius) / total;
    return (depth - c->radius / 3.0) / total;
}

static double drag_per_mass(const struct zswim_state *s, double density,
                            double immersion)
{
    const struct zchar_controller *c = &s->character;
    /* Effective frontal area of an upright swimmer, with Cd = 1. */
    double area = (2.0 * c->radius) * c->height;
    return 0.5 * (density / s->mass) * area * immersion;
}

double zswim_wade_scale(const struct zswim_state *s, double density,
                        double immersion, double speed)
{
    /* Ground traction sets the drive speed. Apply the quadratic drag
     * solution over a fixed response interval to the requested speed. */
    double drag = drag_per_mass(s, density, immersion) * speed * 0.27;
    return isfinite(drag) ? 1.0 / (1.0 + drag) : NAN;
}

static zb_vec acceleration(const struct zswim_state *s,
                           const struct zswim_input *in,
                           const struct zswim_water *water, double depth,
                           double immersion)
{
    const struct zchar_controller *c = &s->character;
    const double pi = 3.14159265358979323846;
    double area = pi * c->radius * c->radius;
    double displaced = immersion * volume_length(c) * area;
    double lift = (water->density / s->mass) * displaced * c->gravity;
    double pitch = in->dive ? in->pitch : 0.0;
    double thrust = in->throttle * (6.0 + sin(2.0 * pi * s->stroke_phase));
    double forward = thrust * cos(pitch);
    zb_vec a = {sin(in->yaw) * forward, lift - c->gravity,
                -cos(in->yaw) * forward};
    if (in->dive) {
        double duck = depth < c->height ? 3.0 : 0.0;
        a.y += thrust * sin(pitch) - duck;
    } else {
        /* Treading damps bobbing. Push up when the airway is close to
         * flooding, including when releasing dive below the surface. */
        double airway = 0.92 * c->height;
        double margin = 0.10 * c->height;
        double onset = depth - (airway - margin);
        double recovery = fmin(1.0, fmax(0.0, onset / margin));
        a.y += recovery * fmax(0.0, -a.y) + fmin(12.0, fmax(0.0, 8.0 * onset));
        a.y -= 2.4 * (c->velocity[1] - water->current.y);
    }
    return a;
}

bool zswim_hydro(struct zswim_state *s, const struct zswim_input *in,
                 const struct zswim_water *water, double depth, double dt)
{
    double *v = s->character.velocity;
    double fraction = zswim_immersion(&s->character, depth);
    zb_vec a = acceleration(s, in, water, depth, fraction);
    double current[] = {water->current.x, water->current.y, water->current.z};
    double force[] = {a.x, a.y, a.z};
    double rel[3];
    for (int i = 0; i < 3; ++i)
        rel[i] = v[i] - current[i] + force[i] * dt;
    double speed = hypot(rel[0], hypot(rel[1], rel[2]));
    double drag = dt * drag_per_mass(s, water->density, fraction) * speed;
    if (!isfinite(drag))
        return false;
    /* Exact quadratic drag update for the force-predicted relative velocity. */
    for (int i = 0; i < 3; ++i)
        v[i] = current[i] + rel[i] / (1.0 + drag);
    return true;
}
