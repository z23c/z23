/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static bool valid_config(const struct zragblend_config *c)
{
    return fabs(c->floor_y) <= 999990 && c->rest_energy > 0 && isfinite(c->rest_energy)
        && c->rest_seconds > 0 && isfinite(c->rest_seconds)
        && c->kp >= 0 && c->kp <= 400 && c->kd >= 0 && c->kd <= 40;
}

enum zcontract_err zragblend_init(struct zragblend *s,
    const struct zragblend_config *config, const zanim_trs *pose, uint32_t count)
{
    if (!s || !config || !pose || count != ZRG_NODE_COUNT)
        return ZCONTRACT_INVALID_ARG;
    size_t n = sizeof s->animation;
    if (zrb_overlap(s, sizeof *s, config, sizeof *config)
        || zrb_overlap(s, sizeof *s, pose, n)
        || zrb_overlap(config, sizeof *config, pose, n))
        return ZCONTRACT_INVALID_ARG;
    if (!valid_config(config))
        return ZCONTRACT_OUT_OF_RANGE;
    struct zragblend next = {.config = *config, .ready = true};
    if (!zrb_sample(pose, NULL, next.animation)
        || !zrg_init(&next.body, 0, config->floor_y, 0))
        return ZCONTRACT_OUT_OF_RANGE;
    zrb_seed(&next);
    *s = next;
    return ZCONTRACT_OK;
}

static void track_velocity(struct zragblend *s, const zanim_trs *prior, double dt)
{
    zrb_track_residual(s, prior, dt);
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i) {
        const zanim_trs *p = &s->animation[i];
        s->linear[i] = scale(sub(from_anim(p->t), from_anim(prior[i].t)), 1 / dt);
        s->angular[i] = scale(zrb_error(from_quat(p->r), from_quat(prior[i].r)), 1 / dt);
    }
}

static bool advance(struct zragblend *s, double dt)
{
    if (s->mode == ZRAGBLEND_RECOVERY_GETUP) {
        zrb_advance_recovery(s, dt);
        return true;
    }
    return s->mode == ZRAGBLEND_KINEMATIC || zrb_physics(s, dt);
}

enum zcontract_err zragblend_tick(struct zragblend *s, const zanim_trs *pose,
    zanim_trs *out, uint32_t count, double dt)
{
    if (!s || !pose || !out || count != ZRG_NODE_COUNT)
        return ZCONTRACT_INVALID_ARG;
    size_t n = sizeof s->animation;
    if (zrb_overlap(s, sizeof *s, out, n) || zrb_overlap(s, sizeof *s, pose, n)
        || zrb_overlap(out, n, pose, n) || !s->ready)
        return ZCONTRACT_INVALID_ARG;
    if (!(dt >= 1e-6 && dt <= 0.05))
        return ZCONTRACT_OUT_OF_RANGE;
    struct zragblend next = *s;
    if (!zrb_sample(pose, s->aligned ? &s->alignment : NULL, next.animation))
        return ZCONTRACT_OUT_OF_RANGE;
    track_velocity(&next, s->animation, dt);
    zanim_trs rendered[ZRG_NODE_COUNT];
    if (!advance(&next, dt) || !zrb_output(&next, rendered))
        return ZCONTRACT_OUT_OF_RANGE;
    *s = next;
    memcpy(out, rendered, n);
    return ZCONTRACT_OK;
}

static bool valid_weights(const float *weights)
{
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i)
        if (!(weights[i] >= 0 && weights[i] <= 1))
            return false;
    return true;
}

static bool enter_full(struct zragblend *s)
{
    zanim_trs rendered[ZRG_NODE_COUNT];
    if (!zrb_output(s, rendered))
        return false;
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i) {
        double w = s->weights[i];
        s->body.pos[i] = from_anim(rendered[i].t);
        s->body.vel[i] = add(scale(s->body.vel[i], w), scale(s->linear[i], 1-w));
        s->spin[i] = add(scale(s->spin[i], w), scale(s->angular[i], 1-w));
        s->residual[i] = add(scale(s->residual[i], w),
                             scale(s->animation_residual[i], 1-w));
        s->physics[i] = rendered[i];
    }
    return true;
}

static bool trigger_buffers(const struct zragblend *s, const float *weights,
                            uint32_t count, const struct zragblend_impact *impact)
{
    return s && weights && impact && count == ZRG_NODE_COUNT
        && !zrb_overlap(s, sizeof *s, weights, sizeof s->weights)
        && !zrb_overlap(s, sizeof *s, impact, sizeof *impact)
        && !zrb_overlap(weights, sizeof s->weights, impact, sizeof *impact)
        && s->ready;
}

static bool valid_impact(enum zragblend_mode mode, const float *weights,
                         const struct zragblend_impact *impact)
{
    return (mode == ZRAGBLEND_PARTIAL_ACTIVE || mode == ZRAGBLEND_FULL_RAGDOLL)
        && impact->node < ZRG_NODE_COUNT && bounded(impact->impulse, 1e6)
        && valid_weights(weights);
}

enum zcontract_err zragblend_trigger(struct zragblend *s, enum zragblend_mode mode,
    const float *weights, uint32_t count, const struct zragblend_impact *impact)
{
    if (!trigger_buffers(s, weights, count, impact))
        return ZCONTRACT_INVALID_ARG;
    if (!valid_impact(mode, weights, impact))
        return ZCONTRACT_OUT_OF_RANGE;
    if (s->mode >= ZRAGBLEND_FULL_RAGDOLL)
        return ZCONTRACT_DENIED;
    if (mode == ZRAGBLEND_PARTIAL_ACTIVE && weights[impact->node] == 0)
        return ZCONTRACT_DENIED;
    struct zragblend next = *s;
    if (s->mode == ZRAGBLEND_KINEMATIC)
        zrb_seed(&next);
    else if (mode == ZRAGBLEND_FULL_RAGDOLL && !enter_full(&next))
        return ZCONTRACT_OUT_OF_RANGE;
    unsigned i = impact->node;
    next.body.vel[i] = add(next.body.vel[i], scale(impact->impulse, next.body.inv_mass[i]));
    next.mode = mode;
    next.settled = false;
    next.energy = 0;
    next.rest_time = 0;
    next.weight = mode == ZRAGBLEND_FULL_RAGDOLL ? 1 : 0;
    memcpy(next.weights, weights, sizeof next.weights);
    *s = next;
    return ZCONTRACT_OK;
}
