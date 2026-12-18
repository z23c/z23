/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztr3_internal.h"

#include <math.h>

static double cooled(double remaining, double dt)
{
    return remaining > dt ? remaining - dt : 0.0;
}

static bool eligible(const struct ztr3_volume *v,
                     const struct ztr3_actor *actor, float pad,
                     const double offset[3])
{
    return actor && v->desc.enabled && (v->desc.actor_mask & actor->mask) != 0
        && ztr3_inside(&v->desc, actor->position, pad, offset);
}

static bool active_plan(const struct ztr3_volume *v,
                        const struct ztr3_pair *pair,
                        const struct ztr3_actor *actor, double dt,
                        const double offset[3], struct ztr3_plan *p)
{
    if (!eligible(v, actor, v->desc.exit_pad_m, offset)) {
        p->exit = true;
        p->keep = v->desc.cooldown_s > 0;
        p->cooldown = v->desc.cooldown_s;
        return true;
    }
    p->keep = p->active = p->stay = true;
    p->elapsed = pair->dwell_elapsed_s + dt;
    if (!isfinite(p->elapsed)) return false;
    p->dwell = !pair->dwell_fired && p->elapsed >= v->desc.dwell_s;
    p->dwell_fired = pair->dwell_fired || p->dwell;
    return true;
}

static void enter_plan(const struct ztr3_volume *v, struct ztr3_plan *p)
{
    p->keep = p->active = p->enter = true;
    p->dwell = v->desc.dwell_s == 0;
    p->dwell_fired = p->dwell;
}

bool ztr3_plan_make(const struct ztr3_volume *v,
                    const struct ztr3_pair *pair,
                    const struct ztr3_actor *actor, double dt,
                    const double offset[3], struct ztr3_plan *out)
{
    *out = (struct ztr3_plan){0};
    if (pair && pair->active) return active_plan(v, pair, actor, dt, offset, out);
    if (pair) out->cooldown = cooled(pair->cooldown_remaining_s, dt);
    if (out->cooldown == 0 && v->armed
        && eligible(v, actor, 0, offset)) enter_plan(v, out);
    else out->keep = out->cooldown > 0;
    return true;
}
