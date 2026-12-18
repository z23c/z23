/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "swim_internal.h"

#include <math.h>

static bool shape_ok(double radius, double height)
{
    return isfinite(radius) && radius >= 1e-6 && isfinite(height) &&
           height >= 2.0 * radius && height <= 1e100;
}

enum zcontract_err zswim_init(struct zswim_state *s, double radius,
                             double height, double mass)
{
    if (!s || !shape_ok(radius, height) || !zcontract_si_finite_mass(mass))
        return ZCONTRACT_INVALID_ARG;
    struct zswim_state next = {.mass = mass, .oxygen = 1.0};
    zchar_controller_init(&next.character, radius, height);
    next.character.gravity = 9.81;
    *s = next;
    return ZCONTRACT_OK;
}

static bool unit(double x)
{
    return x >= 0.0 && x <= 1.0;
}

static bool state_ok(const struct zswim_state *s)
{
    const struct zchar_controller *c = &s->character;
    if (!shape_ok(c->radius, c->height) || !zcontract_si_finite_mass(s->mass))
        return false;
    if (!unit(s->oxygen) || !unit(s->immersion) ||
        !(s->stroke_phase >= 0.0 && s->stroke_phase < 1.0))
        return false;
    if (!isfinite(s->pitch) || !isfinite(s->roll) ||
        !isfinite(s->splash_speed) || s->splash_speed < 0.0)
        return false;
    return s->mode >= ZSWIM_DRY && s->mode <= ZSWIM_WATER_EXIT;
}

static bool motion_ok(const struct zchar_controller *c)
{
    for (int i = 0; i < 3; ++i)
        if (!isfinite(c->position[i]) || !isfinite(c->velocity[i]))
            return false;
    if (!(c->gravity >= 0.0 && c->gravity <= 1e100) ||
        !(c->acceleration >= 0.0 && c->acceleration <= 1e100))
        return false;
    return isfinite(c->walk_speed) && isfinite(c->run_speed) &&
           c->walk_speed > 0.0 && c->run_speed >= c->walk_speed &&
           c->run_speed <= 1e100;
}

static bool timers_ok(const struct zchar_controller *c)
{
    return c->jump_buffer_remaining >= 0.0 && c->jump_buffer_remaining <= 1e100 &&
           c->coyote_remaining >= 0.0 && c->coyote_remaining <= 1e100;
}

static bool controls_ok(const struct zswim_input *in, const struct zswim_water *w)
{
    return unit(in->throttle) && isfinite(in->yaw) &&
           fabs(in->pitch) <= 1.57079632679489661923 &&
           isfinite(in->land.move[0]) && isfinite(in->land.move[1]) &&
           isfinite(w->water_y) && zcontract_si_finite_mass(w->density) &&
           isfinite(w->current.x) && isfinite(w->current.y) && isfinite(w->current.z);
}

static bool world_ok(const struct zchar_world *world)
{
    return world->aabb_count <= ZCHAR_MAX_OBSTACLES &&
           world->plane_count <= ZCHAR_MAX_OBSTACLES &&
           (!world->aabb_count || world->aabbs) &&
           (!world->plane_count || world->planes);
}

static double water_depth(const struct zswim_state *s, const struct zswim_water *w)
{
    const double *p = s->character.position;
    double y = w->height ? w->height(p[0], p[2], w->context) : w->water_y;
    return y - p[1];
}

static bool swimming(enum zswim_mode mode)
{
    return mode == ZSWIM_SURFACE_SWIM || mode == ZSWIM_SUBMERGED_DIVE;
}

static enum zswim_mode classify(enum zswim_mode prev,
                                const struct zchar_controller *c, double depth)
{
    double h = c->height;
    if (depth <= 0.0)
        return ZSWIM_DRY;
    if (!c->grounded)
        return depth >= 0.92 * h ? ZSWIM_SUBMERGED_DIVE : ZSWIM_SURFACE_SWIM;
    /* Keep support across the chest band when walking in, and keep swimming
     * across the same band when coming back. The exit mode uses the land gait. */
    double enter = 0.68 * h;
    double exit = fmax(0.08 * h, enter - 0.11 * h);
    if (swimming(prev) && depth > exit)
        return depth >= 0.92 * h ? ZSWIM_SUBMERGED_DIVE : ZSWIM_SURFACE_SWIM;
    if (depth >= enter)
        return depth >= 0.92 * h ? ZSWIM_SUBMERGED_DIVE : ZSWIM_SURFACE_SWIM;
    if (depth <= (prev == ZSWIM_DRY ? 0.05 : 0.025) * h)
        return ZSWIM_DRY;
    return swimming(prev) || prev == ZSWIM_WATER_EXIT ? ZSWIM_WATER_EXIT : ZSWIM_WADING;
}

static bool land_step(struct zswim_state *s, const struct zswim_input *in,
                      const struct zchar_world *world, const struct zswim_water *w,
                      double depth, double dt)
{
    struct zchar_controller *c = &s->character;
    double walk = c->walk_speed;
    double run = c->run_speed;
    if (s->mode != ZSWIM_DRY) {
        double fraction = zswim_immersion(c, depth);
        /* Use one scale so the character solver retains run >= walk. */
        double speed = in->land.run ? run : walk;
        speed *= fmin(1.0, hypot(in->land.move[0], in->land.move[1]));
        if (in->land.crouch)
            speed *= 0.5;
        double scale = zswim_wade_scale(s, w->density, fraction, speed);
        c->walk_speed *= scale;
        c->run_speed *= scale;
    }
    bool ok = zchar_step(c, &in->land, world, dt);
    c->walk_speed = walk;
    c->run_speed = run;
    return ok;
}

static bool water_motion(struct zchar_controller *c,
                         const struct zchar_world *world, double dt)
{
    /* Keep the character's collision and ground solver. The water solver
     * supplied the acceleration and vertical force for this slice. */
    double gravity = c->gravity;
    double accel = c->acceleration;
    c->gravity = 0.0;
    c->acceleration = 0.0;
    c->jump_buffer_remaining = 0.0;
    c->coyote_remaining = 0.0;
    const struct zchar_input neutral = {0};
    bool ok = zchar_step(c, &neutral, world, dt);
    c->gravity = gravity;
    c->acceleration = accel;
    return ok;
}

static bool ledge_step(struct zswim_state *s, const struct zswim_input *in,
                       const struct zchar_world *world, double dt)
{
    struct zchar_controller *c = &s->character;
    double speed = 1.5 * in->throttle;
    c->velocity[0] = speed * sin(in->yaw);
    c->velocity[1] = 1.25;
    c->velocity[2] = -speed * cos(in->yaw);
    return water_motion(c, world, dt);
}

static bool traverse(struct zswim_state *s, const struct zswim_input *in,
                     const struct zchar_world *world, const struct zswim_water *w,
                     double depth, double dt)
{
    bool transfer = s->mode == ZSWIM_WATER_EXIT && !s->character.grounded;
    if (in->climb && !in->dive && in->throttle > 0.0 &&
        (s->mode == ZSWIM_SURFACE_SWIM || transfer) &&
        zswim_ledge_near(&s->character, world, in->yaw)) {
        s->mode = ZSWIM_WATER_EXIT;
        return ledge_step(s, in, world, dt);
    }
    if (swimming(s->mode))
        return zswim_hydro(s, in, w, depth, dt) && water_motion(&s->character, world, dt);
    if (transfer && in->climb) {
        struct zswim_input toward_ledge = *in;
        toward_ledge.land.move[0] = in->throttle * sin(in->yaw);
        toward_ledge.land.move[1] = -in->throttle * cos(in->yaw);
        return land_step(s, &toward_ledge, world, w, depth, dt);
    }
    return land_step(s, in, world, w, depth, dt);
}

static void telemetry(struct zswim_state *s, const struct zswim_input *in,
                      double depth, double dt)
{
    const struct zchar_controller *c = &s->character;
    bool wet_airway = depth >= 0.92 * c->height;
    s->immersion = zswim_immersion(c, depth);
    s->oxygen = fmin(1.0, fmax(0.0, s->oxygen + dt * (wet_airway ? -0.08 : 0.50)));
    if (swimming(s->mode)) {
        double phase = s->stroke_phase + dt * (0.6 + 0.9 * in->throttle);
        s->stroke_phase = phase - floor(phase);
        s->pitch = in->dive ? in->pitch : 0.0;
        s->roll = 0.18 * in->throttle * sin(6.28318530717958647692 * s->stroke_phase);
    } else {
        s->stroke_phase = 0.0;
        s->pitch = 0.0;
        s->roll = 0.0;
    }
}

static enum zcontract_err slice(struct zswim_state *s, const struct zswim_input *in,
                                const struct zchar_world *world,
                                const struct zswim_water *w, double *depth,
                                double dt)
{
    struct zchar_controller *c = &s->character;
    bool started_airborne = !c->grounded;
    if (!(s->mode == ZSWIM_WATER_EXIT && started_airborne && *depth <= 0.0))
        s->mode = classify(s->mode, c, *depth);
    double incoming_y = c->velocity[1];
    if (!traverse(s, in, world, w, *depth, dt))
        return ZCONTRACT_OUT_OF_RANGE;
    double after = water_depth(s, w);
    if (!isfinite(after))
        return ZCONTRACT_INVALID_ARG;
    if (!(s->mode == ZSWIM_WATER_EXIT && !c->grounded))
        s->mode = classify(s->mode, c, after);
    if (*depth <= 0.0 && after > 0.0 && started_airborne && !c->grounded)
        s->splash_speed = fmax(s->splash_speed, -fmin(incoming_y, c->velocity[1]));
    telemetry(s, in, after, dt);
    *depth = after;
    return ZCONTRACT_OK;
}

static bool tick_ok(double dt)
{
    return zcontract_si_finite_dt(dt) && dt >= 1e-6 && dt <= 0.25;
}

static bool step_inputs_ok(const struct zswim_state *s, const struct zswim_input *in,
                           const struct zchar_world *world, const struct zswim_water *w,
                           double dt)
{
    if (!s || !in || !world || !w || !tick_ok(dt))
        return false;
    return state_ok(s) && motion_ok(&s->character) && timers_ok(&s->character) &&
           controls_ok(in, w) && world_ok(world);
}

enum zcontract_err zswim_step(struct zswim_state *s, const struct zswim_input *in,
                             const struct zchar_world *world,
                             const struct zswim_water *w, double dt)
{
    if (!step_inputs_ok(s, in, world, w, dt))
        return ZCONTRACT_INVALID_ARG;
    double depth = water_depth(s, w);
    if (!isfinite(depth))
        return ZCONTRACT_INVALID_ARG;

    struct zswim_state next = *s;
    next.splash_speed = 0.0;
    int count = (int)ceil(dt * 120.0);
    for (int i = 0; i < count; ++i) {
        enum zcontract_err err = slice(&next, in, world, w, &depth, dt / count);
        if (err != ZCONTRACT_OK)
            return err;
    }
    if (!state_ok(&next) || !motion_ok(&next.character))
        return ZCONTRACT_OUT_OF_RANGE;
    *s = next;
    return ZCONTRACT_OK;
}
