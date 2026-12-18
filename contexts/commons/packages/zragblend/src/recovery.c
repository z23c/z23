/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static bool heading(zdq_pose pose, double *yaw)
{
    zdq_vec left, front, up;
    if (!zdq_direction(pose, (zdq_vec){1,0,0}, &left)
        || !zdq_direction(pose, (zdq_vec){0,0,1}, &front)
        || !zdq_direction(pose, (zdq_vec){0,1,0}, &up))
        return false;
    if (hypot(left.x, left.z) >= 0.1)
        *yaw = atan2(-left.z, left.x);
    else if (hypot(front.x, front.z) >= hypot(up.x, up.z))
        *yaw = atan2(front.x, front.z);
    else
        *yaw = atan2(up.x, up.z);
    return true;
}

static bool align(struct zragblend *s, zdq_pose settled, zanim_trs root)
{
    zdq_pose authored, rotation;
    double a, b;
    if (!zdq_make(from_quat(root.r), (zdq_vec){0}, &authored)
        || !heading(settled, &a) || !heading(authored, &b))
        return false;
    quat yaw = zrb_rotation((vec){0,a-b,0});
    zdq_vec origin;
    vec p = from_anim(root.t), target = s->body.pos[ZRG_PELVIS];
    if (!zdq_make(yaw, (zdq_vec){0}, &rotation)
        || !zdq_point(rotation, (zdq_vec){p.x,p.y,p.z}, &origin))
        return false;
    return zdq_make(yaw, (zdq_vec){target.x-origin.x, s->config.floor_y,
                                  target.z-origin.z}, &s->alignment);
}

static bool prepare(struct zragblend *s, const zanim_trs *supine, const zanim_trs *prone)
{
    zanim_trs up[ZRG_NODE_COUNT], down[ZRG_NODE_COUNT];
    zdq_pose pelvis;
    zdq_vec front;
    if (!zrb_sample(supine, NULL, up) || !zrb_sample(prone, NULL, down)
        || !zdq_make(from_quat(s->physics[ZRG_PELVIS].r), (zdq_vec){0}, &pelvis)
        || !zdq_direction(pelvis, (zdq_vec){0,0,1}, &front))
        return false;
    s->facing = front.y >= 0 ? ZRAGBLEND_SUPINE : ZRAGBLEND_PRONE;
    const zanim_trs *chosen = s->facing == ZRAGBLEND_SUPINE ? up : down;
    return align(s, pelvis, chosen[ZRG_PELVIS])
        && zrb_sample(chosen, &s->alignment, s->animation);
}

static bool recovery_buffers(const struct zragblend *s, const zanim_trs *supine,
                             const zanim_trs *prone, zanim_trs *out, uint32_t count)
{
    size_t n = sizeof s->animation;
    return s && supine && prone && out && count == ZRG_NODE_COUNT
        && !zrb_overlap(s, sizeof *s, supine, n) && !zrb_overlap(s, sizeof *s, prone, n)
        && !zrb_overlap(s, sizeof *s, out, n) && !zrb_overlap(supine, n, prone, n)
        && !zrb_overlap(supine, n, out, n) && !zrb_overlap(prone, n, out, n)
        && s->ready;
}

enum zcontract_err zragblend_getup(struct zragblend *s, const zanim_trs *supine,
    const zanim_trs *prone, zanim_trs *out, uint32_t count, double duration)
{
    if (!recovery_buffers(s, supine, prone, out, count))
        return ZCONTRACT_INVALID_ARG;
    if (!(duration > 0 && isfinite(duration)))
        return ZCONTRACT_OUT_OF_RANGE;
    if (s->mode != ZRAGBLEND_FULL_RAGDOLL || !s->settled)
        return ZCONTRACT_DENIED;
    struct zragblend next = *s;
    if (!prepare(&next, supine, prone))
        return ZCONTRACT_OUT_OF_RANGE;
    next.aligned = true;
    next.mode = ZRAGBLEND_RECOVERY_GETUP;
    next.duration = duration;
    next.elapsed = 0;
    next.weight = 1;
    memcpy(out, next.physics, sizeof next.physics);
    *s = next;
    return ZCONTRACT_OK;
}

void zrb_advance_recovery(struct zragblend *s, double dt)
{
    s->elapsed = fmin(s->duration, s->elapsed + dt);
    double t = s->elapsed / s->duration, u = 1 - t;
    s->weight = u*u*u * (1 + 3*t + 6*t*t);
    if (t == 1)
        s->mode = ZRAGBLEND_KINEMATIC;
}
