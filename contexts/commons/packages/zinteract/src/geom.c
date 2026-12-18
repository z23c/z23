/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

bool zi_vfinite(struct zcol_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static struct zcol_vec3 zi_sub(struct zcol_vec3 a, struct zcol_vec3 b)
{
    struct zcol_vec3 d;
    d.x = a.x - b.x;
    d.y = a.y - b.y;
    d.z = a.z - b.z;
    return d;
}

static float zi_dot(struct zcol_vec3 a, struct zcol_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static float zi_len2(struct zcol_vec3 v)
{
    return zi_dot(v, v);
}

bool zi_aabb_ok(struct zcol_aabb box)
{
    if (!zi_vfinite(box.min) || !zi_vfinite(box.max)) return false;
    if (!(box.min.x < box.max.x)) return false;
    if (!(box.min.y < box.max.y)) return false;
    if (!(box.min.z < box.max.z)) return false;
    return true;
}

bool zi_mask_ok(uint32_t have, uint32_t need)
{
    return (have & need) == need;
}

bool zi_locked_blocks(uint32_t flags, uint16_t verb)
{
    if ((flags & ZI_LOCKED) == 0) return false;
    if (verb == ZI_LOCK || verb == ZI_INSPECT || verb == ZI_TALK) return false;
    return true;
}

enum zi_err zi_actor_ok(const struct zi_actor *actor)
{
    if (!actor || actor->id == 0) return ZI_ERR_ARG;
    if (!isfinite(actor->time_s) || actor->time_s < 0.f) return ZI_ERR_ARG;
    if (!isfinite(actor->reach) || !(actor->reach > 0.f)) return ZI_ERR_ARG;
    if (!zi_vfinite(actor->position) || !zi_vfinite(actor->gaze_origin)) return ZI_ERR_ARG;
    if (!zi_vfinite(actor->gaze_dir)) return ZI_ERR_ARG;
    return ZI_OK;
}

enum zi_err zi_gaze_unit(struct zcol_vec3 gaze, struct zcol_vec3 *out)
{
    float dist2 = zi_len2(gaze);
    float inv;
    if (!(dist2 > 1e-12f) || !isfinite(dist2)) return ZI_ERR_ARG;
    if (!out) return ZI_OK;
    inv = 1.f / sqrtf(dist2);
    out->x = gaze.x * inv;
    out->y = gaze.y * inv;
    out->z = gaze.z * inv;
    return ZI_OK;
}

static int32_t zi_milli(float v)
{
    float scaled;
    if (!isfinite(v)) return 0;
    if (v > 2000000.f) return 2000000000;
    if (v < -2000000.f) return -2000000000;
    scaled = v >= 0.f ? v * 1000.f + 0.5f : v * 1000.f - 0.5f;
    return (int32_t)scaled;
}

static bool zi_reach(struct zcol_vec3 from, struct zcol_vec3 to, float reach, float radius, float *dist)
{
    struct zcol_vec3 delta = zi_sub(to, from);
    float dist2 = zi_len2(delta);
    float lim = reach < radius ? reach : radius;
    if (!isfinite(dist2)) return false;
    if (!(lim > 0.f) || dist2 > lim * lim) return false;
    if (dist) *dist = sqrtf(dist2);
    return true;
}

static bool zi_facing(struct zcol_vec3 gaze, struct zcol_vec3 from, struct zcol_vec3 to, float facing_cos)
{
    struct zcol_vec3 delta = zi_sub(to, from);
    float dist2 = zi_len2(delta);
    float dot = zi_dot(gaze, delta);
    float limit;
    if (!(dist2 > 1e-12f) || facing_cos <= -1.f) return true;
    if (dot < 0.f)
        return facing_cos < 0.f && dot * dot <= facing_cos * facing_cos * dist2;
    if (facing_cos < 0.f) return true;
    limit = facing_cos * facing_cos * dist2;
    return dot * dot >= limit;
}

bool zi_los_blocked(const struct zcol_aabb *boxes, uint32_t count,
                    struct zcol_vec3 from, struct zcol_vec3 to)
{
    struct zcol_vec3 delta = zi_sub(to, from);
    struct zcol_sphere sphere;
    uint32_t i;
    if (!(zi_len2(delta) > 1e-12f)) return false;
    sphere.center = from;
    sphere.radius = 0.f;
    for (i = 0; i < count; i++) {
        struct zcol_sweep hit;
        if (zcol_sweep_sphere_aabb(sphere, delta, boxes[i], &hit) && hit.hit) return true;
    }
    return false;
}

static enum zi_err zi_gate_view(const struct zi_actor *actor, const struct zi_target *target,
                                const struct zi_affordance *aff, int mode,
                                const struct zcol_aabb *boxes, uint32_t box_count, float *dist)
{
    struct zcol_vec3 gaze;
    enum zi_err err = zi_gaze_unit(actor->gaze_dir, &gaze);
    if (err != ZI_OK) return err;
    if (!zi_reach(actor->position, target->point, actor->reach, aff->radius, dist))
        return ZI_ERR_REACH;
    if (mode == ZI_GATE_BEGIN &&
        !zi_facing(gaze, actor->gaze_origin, target->point, aff->facing_cos))
        return ZI_ERR_FACING;
    if ((aff->flags & ZI_NEED_LOS) != 0 &&
        zi_los_blocked(boxes, box_count, actor->gaze_origin, target->point))
        return ZI_ERR_OCCLUDED;
    return ZI_OK;
}

enum zi_err zi_gate(const struct zi_registry *reg, const struct zi_actor *actor,
                    const struct zi_target *target, uint32_t affordance_index,
                    int mode, float *dist_out)
{
    const struct zi_affordance *aff;
    enum zi_err err = zi_actor_ok(actor);
    float dist = 0.f;
    if (err != ZI_OK) return err;
    if (!reg || !target || affordance_index >= target->affordance_count) return ZI_ERR_RANGE;
    aff = &target->aff[affordance_index].desc;
    if (!zi_mask_ok(actor->capability_mask, aff->require_mask)) return ZI_ERR_CAPABILITY;
    if (zi_locked_blocks(target->flags, aff->verb)) return ZI_ERR_DENIED;
    if (mode == ZI_GATE_BEGIN && actor->time_s < target->aff[affordance_index].cooldown_until)
        return ZI_ERR_COOLDOWN;
    err = zi_gate_view(actor, target, aff, mode, reg->occluders, reg->occ_count, &dist);
    if (err != ZI_OK) return err;
    if (dist_out) *dist_out = dist;
    return ZI_OK;
}

static float zi_cosine(struct zcol_vec3 gaze, struct zcol_vec3 from, struct zcol_vec3 to)
{
    struct zcol_vec3 delta = zi_sub(to, from);
    float dist2 = zi_len2(delta);
    if (!(dist2 > 1e-12f)) return 1.f;
    return zi_dot(gaze, delta) / sqrtf(dist2);
}

static float zi_prox(const struct zi_actor *actor, struct zcol_vec3 point)
{
    float dist = sqrtf(zi_len2(zi_sub(point, actor->position)));
    float prox = 0.f;
    if (actor->reach > 0.f) prox = 1.f - dist / actor->reach;
    if (prox < 0.f) return 0.f;
    if (prox > 1.f) return 1.f;
    return prox;
}

int32_t zi_score(const struct zi_actor *actor, struct zcol_vec3 point, float priority)
{
    struct zcol_vec3 gaze;
    float cosine;
    if (zi_gaze_unit(actor->gaze_dir, &gaze) != ZI_OK) return 0;
    cosine = zi_cosine(gaze, actor->gaze_origin, point);
    if (cosine < 0.f) cosine = 0.f;
    if (cosine > 1.f) cosine = 1.f;
    return zi_milli(cosine) * ZI_GAZE_WEIGHT + zi_milli(zi_prox(actor, point)) * ZI_PROX_WEIGHT +
           zi_milli(priority);
}
