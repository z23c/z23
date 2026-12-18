/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>
#include <math.h>

static const uint32_t rig_seal = UINT32_C(0x5a414c52);

static bool nonnegative(double x)
{
    return isfinite(x) && x >= 0.0;
}

static bool coverage_valid(double x)
{
    return nonnegative(x) && x <= 1.0;
}

static bool vector_valid(zanim_vec3 v)
{
    /* Leave room for subtraction and interpolation in single precision. */
    return fabsf(v.x) <= FLT_MAX / 4 && fabsf(v.y) <= FLT_MAX / 4
        && fabsf(v.z) <= FLT_MAX / 4;
}

static bool transform_valid(zanim_trs p)
{
    double norm = (double)p.r.w * p.r.w + (double)p.r.x * p.r.x
        + (double)p.r.y * p.r.y + (double)p.r.z * p.r.z;
    return vector_valid(p.t) && vector_valid(p.s) && fabs(norm - 1.0) <= 1e-6;
}

static bool channel_valid(zanim_channel ch, double duration_s)
{
    if (ch.count && !ch.keys)
        return false;
    double last = -1.0;
    for (uint32_t i = 0; i < ch.count; ++i) {
        const zanim_key *key = &ch.keys[i];
        if (!nonnegative(key->time) || key->time <= last || key->time > duration_s
            || !transform_valid(key->pose))
            return false;
        last = key->time;
    }
    return true;
}

size_t zal_pose_storage_count(uint32_t bone_count)
{
    const size_t max_bones = SIZE_MAX / sizeof(zanim_trs) / 4u;
    if (bone_count > max_bones)
        return 0;
    return (size_t)bone_count * 4u;
}

static bool rig_layout_valid(const struct zal_rig *rig)
{
    if (!rig || !rig->bones || !rig->channels || !zal_pose_storage_count(rig->bone_count)
        || !isfinite(rig->duration_s) || rig->duration_s <= 0.0
        || rig->tier_bones[ZAL_LOD0_HERO] != rig->bone_count)
        return false;
    uint32_t upper = rig->bone_count;
    for (unsigned i = 0; i < ZAL_LOD_CULLED; ++i) {
        uint32_t count = rig->tier_bones[i];
        if (count == 0 || count > upper)
            return false;
        upper = count;
    }
    return true;
}

enum zcontract_err zal_rig_init(struct zal_rig *out, const struct zal_rig *descriptor)
{
    if (!out || !rig_layout_valid(descriptor))
        return ZCONTRACT_INVALID_ARG;
    for (uint32_t i = 0; i < descriptor->bone_count; ++i) {
        const zanim_bone *bone = &descriptor->bones[i];
        if (bone->parent_idx < -1 || (int64_t)bone->parent_idx >= i
            || !transform_valid(bone->bind)
            || !channel_valid(descriptor->channels[i], descriptor->duration_s))
            return ZCONTRACT_INVALID_ARG;
    }
    *out = *descriptor;
    out->seal = rig_seal;
    return ZCONTRACT_OK;
}

static bool rig_ready(const struct zal_rig *rig)
{
    return rig && rig->seal == rig_seal && rig_layout_valid(rig);
}

enum zcontract_err zal_actor_init(struct zal_actor *out, const struct zal_rig *rig,
                                 uint64_t actor_id, double initial_phase_s,
                                 zanim_trs *storage, size_t capacity)
{
    if (!out || !storage || !rig_ready(rig) || !nonnegative(initial_phase_s))
        return ZCONTRACT_INVALID_ARG;
    if (capacity < zal_pose_storage_count(rig->bone_count))
        return ZCONTRACT_CAPACITY;
    for (size_t i = 0; i < (size_t)rig->bone_count * 4u; ++i)
        storage[i] = rig->bones[i % rig->bone_count].bind;
    *out = (struct zal_actor){
        .rig = rig, .pose = storage, .storage = storage, .storage_capacity = capacity,
        .actor_id = actor_id, .phase_s = initial_phase_s, .lod = ZAL_LOD_CULLED,
    };
    return ZCONTRACT_OK;
}

static bool thresholds_valid(const struct zal_config *config)
{
    double prev_dist = 0.0;
    double prev_coverage = 2.0;
    for (unsigned i = 0; i < ZAL_LOD_CULLED; ++i) {
        struct zal_threshold t = config->tiers[i];
        if (!isfinite(t.enter_dist_m * (1.0 + config->hysteresis))
            || !(t.enter_dist_m > prev_dist) || !coverage_valid(t.min_coverage)
            || t.min_coverage >= prev_coverage)
            return false;
        prev_dist = t.enter_dist_m;
        prev_coverage = t.min_coverage;
    }
    return true;
}

static bool config_valid(const struct zal_config *config)
{
    return config && nonnegative(config->hysteresis)
        && nonnegative(config->blend_duration_s) && thresholds_valid(config);
}

static enum zcontract_err actor_valid(const struct zal_actor *actor, double dt_s)
{
    if (!rig_ready(actor->rig) || !actor->storage || actor->pose != actor->storage
        || (unsigned)actor->lod > ZAL_LOD_CULLED || !nonnegative(actor->phase_s)
        || !nonnegative(actor->fade_elapsed_s))
        return ZCONTRACT_INVALID_ARG;
    uint32_t count = actor->rig->bone_count;
    size_t required = zal_pose_storage_count(count);
    if (!required || actor->fade_bones > count)
        return ZCONTRACT_INVALID_ARG;
    if (actor->storage_capacity < required)
        return ZCONTRACT_CAPACITY;
    if (!isfinite(actor->phase_s + dt_s))
        return ZCONTRACT_OVERFLOW;
    return ZCONTRACT_OK;
}

struct storage_range {
    uintptr_t first, last;
};

static struct storage_range storage_range(const struct zal_actor *actor)
{
    uintptr_t first = (uintptr_t)actor->storage;
    size_t bytes = zal_pose_storage_count(actor->rig->bone_count) * sizeof(zanim_trs);
    return (struct storage_range){first, first + (bytes - 1)};
}

static bool ranges_overlap(struct storage_range a, struct storage_range b)
{
    return a.first <= b.last && b.first <= a.last;
}

static bool storage_disjoint(const struct zal_actor *actors, size_t i,
                             struct storage_range *bounds)
{
    struct storage_range range = storage_range(&actors[i]);
    if (range.last < range.first)
        return false;
    /* Ordered storage stays linear. Check individual ranges for gaps within the bounds. */
    if (ranges_overlap(range, *bounds)) {
        for (size_t j = 0; j < i; ++j) {
            if (ranges_overlap(range, storage_range(&actors[j])))
                return false;
        }
    }
    if (range.first < bounds->first)
        bounds->first = range.first;
    if (range.last > bounds->last)
        bounds->last = range.last;
    return true;
}

enum zcontract_err zal_validate_frame(const struct zal_config *config, double dt_s,
                                     const struct zal_actor *actors, size_t actor_count,
                                     const struct zal_view *views, size_t view_count,
                                     const struct zal_frame_stats *out,
                                     size_t *full_equivalent)
{
    if (!out || !actors || !views || !nonnegative(dt_s) || !config_valid(config))
        return ZCONTRACT_INVALID_ARG;
    if (view_count < actor_count)
        return ZCONTRACT_CAPACITY;
    size_t full = 0;
    struct storage_range bounds = {.first = UINTPTR_MAX};
    for (size_t i = 0; i < actor_count; ++i) {
        if (!nonnegative(views[i].distance_m) || !coverage_valid(views[i].coverage))
            return ZCONTRACT_INVALID_ARG;
        enum zcontract_err error = actor_valid(&actors[i], dt_s);
        if (error != ZCONTRACT_OK)
            return error;
        if (!storage_disjoint(actors, i, &bounds))
            return ZCONTRACT_INVALID_ARG;
        uint32_t count = actors[i].rig->bone_count;
        if (count > SIZE_MAX - full)
            return ZCONTRACT_OVERFLOW;
        full += count;
    }
    *full_equivalent = full;
    return ZCONTRACT_OK;
}
