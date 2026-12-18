/* SPDX-License-Identifier: Apache-2.0 */
#include "zpt_internal.h"

static bool valid_action(const struct zpt_action *a)
{
    switch (a->op) {
    case ZPT_MOVE_TO:
    case ZPT_VERIFY_IN_ZONE:
        return (a->op != ZPT_MOVE_TO || a->ticks) && zpt_finite(a->target) &&
               isfinite(a->radius) && a->radius >= 0;
    case ZPT_PRESS_BUTTON:
    case ZPT_WAIT:
        return a->ticks > 0;
    case ZPT_VERIFY_SCORE_GE:
        return true;
    default:
        return false;
    }
}

static bool valid_limits(const struct zpt_limits *l, uint32_t capacity)
{
    return l && l->max_ticks && l->max_ticks <= capacity && l->stuck_ticks &&
           isfinite(l->kill_plane_y) && isfinite(l->max_speed) && l->max_speed >= 0 &&
           isfinite(l->max_energy) && l->max_energy >= 0;
}

static bool valid_plan(const struct zpt_action *plan, uint32_t count)
{
    if (!plan || !count)
        return false;
    for (uint32_t i = 0; i < count; ++i)
        if (!valid_action(&plan[i]))
            return false;
    return true;
}

struct progress {
    double best;
    uint32_t stalled, elapsed;
};

static uint32_t advance(const struct zpt_action *a, const struct zpt_sample *s,
                        struct progress *p, uint32_t stuck_ticks, struct zpt_run *run)
{
    ++p->elapsed;
    if (a->op == ZPT_MOVE_TO || a->op == ZPT_VERIFY_IN_ZONE) {
        double d = zpt_distance2(s->position, a->target);
        if (d > (double)a->radius * a->radius) {
            if (a->op == ZPT_VERIFY_IN_ZONE)
                return ZPT_FAIL_ZONE;
            if (d < p->best) {
                p->best = d;
                p->stalled = 0;
            } else if (++p->stalled >= stuck_ticks) {
                return ZPT_FAIL_STUCK;
            }
            return p->elapsed == a->ticks ? ZPT_FAIL_TIMEOUT : ZPT_PASS;
        }
    } else if (a->op == ZPT_VERIFY_SCORE_GE) {
        if (s->score < a->score)
            return ZPT_FAIL_SCORE;
    } else if (p->elapsed < a->ticks) {
        return ZPT_PASS;
    }
    ++run->completed;
    *p = (struct progress){0};
    return ZPT_PASS;
}

uint32_t zpt_run_scenario(const struct zpt_action *plan, uint32_t count,
                          struct zpt_vec initial, const struct zpt_limits *limits,
                          zpt_step_fn step, void *world, struct zpt_sample *trace,
                          uint32_t capacity, struct zpt_run *out)
{
    if (!out)
        return ZPT_FAIL_INVALID;
    *out = (struct zpt_run){.failures = ZPT_FAIL_INVALID};
    if (!step || !trace || !zpt_finite(initial) || !valid_limits(limits, capacity) ||
        !valid_plan(plan, count))
        return out->failures;

    struct progress p = {0};
    while (out->completed < count) {
        uint32_t tick = out->ticks;
        const struct zpt_action *a = &plan[out->completed];
        if (!p.elapsed && a->op == ZPT_MOVE_TO)
            p.best = zpt_distance2(initial, a->target);
        struct zpt_sample *s = &trace[tick];
        *s = (struct zpt_sample){0};
        out->fail_tick = tick;
        if (!step(world, tick, a, s))
            return out->failures = ZPT_FAIL_INVALID;
        out->failures = zpt_watch(s, limits, out);
        ++out->ticks;
        if (out->failures)
            return out->failures;
        out->digest = zpt_digest(out->digest, tick, s);
        initial = s->position;
        out->failures = advance(a, s, &p, limits->stuck_ticks, out);
        if (out->failures)
            return out->failures;
        if (out->ticks == limits->max_ticks && out->completed < count)
            return out->failures = ZPT_FAIL_TIMEOUT;
    }
    out->fail_tick = UINT32_MAX;
    return ZPT_PASS;
}
