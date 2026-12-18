/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zexp_internal.h"

#include <math.h>

static const double SACCADE_S = 0.12;
static const double BLINK_S = 0.15;
static const double CLOSE_S = 0.05;
static const double SHIFT_DEG = 12.0;

static double angle_deg(double ax, double ay, double az, double bx, double by, double bz)
{
    double la = hypot(hypot(ax, ay), az);
    double lb = hypot(hypot(bx, by), bz);
    double c;
    if (!(la > 0.0) || !(lb > 0.0))
        return 180.0;
    c = (ax * bx + ay * by + az * bz) / (la * lb);
    c = zexp_clamp(c, -1.0, 1.0);
    return acos(c) * 57.29577951308232;
}

static double blink_gap(uint64_t *rng)
{
    double u = (double)(zexp_rng(rng) >> 11) * (1.0 / 9007199254740992.0);
    return 3.0 + 3.0 * u;
}

static void blink_trigger(zexp_actor *actor)
{
    if (actor->blinking)
        return;
    actor->blinking = 1;
    actor->blink_age = 0.0;
    if (actor->blink_at < actor->time + 0.45)
        actor->blink_at = actor->time + blink_gap(&actor->rng);
}

static double smooth(double t)
{
    t = zexp_clamp(t, 0.0, 1.0);
    return t * t * (3.0 - 2.0 * t);
}

static double blink_weight(zexp_actor *actor, double dt, int hold)
{
    double age;
    double t;
    if (!actor->blinking && !hold && actor->time >= actor->blink_at) {
        actor->blinking = 1;
        actor->blink_age = 0.0;
        actor->blink_at = actor->time + blink_gap(&actor->rng);
    }
    if (!actor->blinking)
        return 0.0;
    actor->blink_age += dt;
    age = actor->blink_age;
    if (age >= BLINK_S) {
        actor->blinking = 0;
        actor->blink_age = -1.0;
        return 0.0;
    }
    t = age < CLOSE_S ? age / CLOSE_S : (BLINK_S - age) / (BLINK_S - CLOSE_S);
    return smooth(t);
}

static double lid(double pitch, double blink)
{
    double follow = 0.12 - 0.004 * pitch;
    follow = zexp_clamp(follow, 0.0, 1.0);
    return zexp_clamp(follow + (1.0 - follow) * blink, 0.0, 1.0);
}

static void drift(zexp_actor *actor, zfac_vec *aim)
{
    if (actor->saccade_u < 1.0)
        return;
    aim->x += 0.012 * sin(1.7 * actor->time);
    aim->y += 0.008 * sin(2.1 * actor->time);
}

static int look(zexp_actor *actor, zfac_vec aim, double dt, double blink)
{
    zfac_vec origin = {0.0, 0.0, 0.0};
    zb_vec target;
    if (!zfac_track(&actor->gaze, origin, aim, dt))
        return ZEXP_ERR_VALUE;
    target.x = aim.x;
    target.y = aim.y;
    target.z = aim.z;
    if (!zb_track(actor->saccade_from, target, 0.064, actor->saccade_u, -1.0,
                  &actor->eyes))
        return ZEXP_ERR_VALUE;
    actor->eyes.left.closure = lid(actor->eyes.left.pitch, blink);
    actor->eyes.right.closure = lid(actor->eyes.right.pitch, blink);
    return ZEXP_OK;
}

static void breathe(zexp_actor *actor, double dt)
{
    double nose;
    actor->breath_phase += dt * (2.0 * 3.141592653589793 * 0.23);
    if (actor->breath_phase > 6.283185307179586)
        actor->breath_phase -= 6.283185307179586;
    actor->breath = 0.5 + 0.5 * sin(actor->breath_phase);
    nose = actor->au[ZFAC_NOSE_WRINKLE] + 0.035 * actor->breath;
    actor->au[ZFAC_NOSE_WRINKLE] = zexp_clamp(nose, 0.0, 1.0);
}

int zexp_gaze_step(zexp_actor *actor, zfac_vec gaze, double dt)
{
    double shift;
    double blink;
    zfac_vec aim;
    int hold;
    shift = angle_deg(actor->gaze_x, actor->gaze_y, actor->gaze_z, gaze.x, gaze.y,
                      gaze.z);
    if (shift > SHIFT_DEG) {
        actor->saccade_from = actor->eyes;
        actor->saccade_u = 0.0;
        blink_trigger(actor);
    }
    actor->gaze_x = gaze.x;
    actor->gaze_y = gaze.y;
    actor->gaze_z = gaze.z;
    actor->saccade_u += dt / SACCADE_S;
    if (actor->saccade_u > 1.0)
        actor->saccade_u = 1.0;
    aim = gaze;
    drift(actor, &aim);
    hold = actor->saccade_u < 1.0;
    blink = blink_weight(actor, dt, hold);
    if (look(actor, aim, dt, blink))
        return ZEXP_ERR_VALUE;
    breathe(actor, dt);
    return ZEXP_OK;
}
