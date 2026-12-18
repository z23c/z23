/* SPDX-License-Identifier: Apache-2.0 */
#include "zpt_internal.h"

static uint32_t validate_sample(const struct zpt_sample *s)
{
    if (!zpt_finite(s->position) || !zpt_finite(s->velocity) ||
        !isfinite(s->mass_kg) || !isfinite(s->gravity) || !isfinite(s->frame_ms))
        return ZPT_FAIL_NONFINITE;
    if (s->mass_kg <= 0 || s->gravity < 0 || s->frame_ms < 0)
        return ZPT_FAIL_INVALID;
    return ZPT_PASS;
}

uint32_t zpt_watch(const struct zpt_sample *s, const struct zpt_limits *limits,
                   struct zpt_run *run)
{
    uint32_t flags = validate_sample(s);
    if (flags)
        return flags;
    double v2 = zpt_distance2(s->velocity, (struct zpt_vec){0});
    double speed = sqrt(v2);
    double energy = s->mass_kg * (0.5 * v2 + (double)s->gravity * s->position.y);
    if (!run->ticks || energy > run->peak_energy)
        run->peak_energy = energy;
    if (speed > run->peak_speed)
        run->peak_speed = speed;
    if (energy > limits->max_energy || speed > limits->max_speed)
        flags |= ZPT_FAIL_PHYSICS_BLOWUP;
    if (s->position.y < limits->kill_plane_y)
        flags |= ZPT_FAIL_FALL;
    return flags;
}

static bool valid_revision(const struct zpt_revision *r)
{
    return r && r->trace && r->count && isfinite(r->p99_ms) && r->p99_ms >= 0;
}

uint32_t zpt_compare(const struct zpt_revision *g, const struct zpt_revision *c,
                     const struct zpt_tolerance *t)
{
    if (!valid_revision(g) || !valid_revision(c) || !t ||
        !isfinite(t->max_p99_regression_pct) || t->max_p99_regression_pct < 0 ||
        !isfinite(t->max_trajectory_err_m) || t->max_trajectory_err_m < 0)
        return ZPT_FAIL_INVALID;

    uint32_t flags = ZPT_PASS;
    if (100.0 * c->p99_ms > (100.0 + t->max_p99_regression_pct) * g->p99_ms)
        flags |= ZPT_FAIL_REGRESSION;
    if (t->require_exact_digest && c->digest != g->digest)
        flags |= ZPT_FAIL_DIGEST;
    if (c->count != g->count)
        return flags | ZPT_FAIL_TRAJECTORY;
    double max2 = (double)t->max_trajectory_err_m * t->max_trajectory_err_m;
    for (uint32_t i = 0; i < g->count; ++i) {
        flags |= validate_sample(&g->trace[i]) | validate_sample(&c->trace[i]);
        if (zpt_distance2(g->trace[i].position, c->trace[i].position) > max2)
            flags |= ZPT_FAIL_TRAJECTORY;
    }
    return flags;
}
