/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

static const unsigned strides[] = {1, 1, 2, 4};

static bool meets(struct zal_threshold threshold, struct zal_view view, double band)
{
    const double factor = 1.0 + band;
    return view.distance_m <= threshold.enter_dist_m * factor
        && view.coverage >= threshold.min_coverage / factor;
}

static enum zal_lod select_lod(const struct zal_config *config, enum zal_lod current,
                              struct zal_view view)
{
    if (!view.visible)
        return ZAL_LOD_CULLED;

    for (enum zal_lod tier = ZAL_LOD0_HERO; tier < ZAL_LOD_CULLED; ++tier) {
        double band = tier == current ? config->hysteresis : 0.0;
        if (meets(config->tiers[tier], view, band))
            return tier;
    }
    return ZAL_LOD_CULLED;
}

static zanim_trs blend(zanim_trs from, zanim_trs to, double weight)
{
    if (weight <= 0.0)
        return from;
    if (weight >= 1.0)
        return to;
    zanim_trs pose;
    if (zanim_blend_poses(&from, &to, 1, (float)weight, &pose) != 0)
        return from;
    return pose;
}

static uint32_t key_ceiling(zanim_channel ch, double time)
{
    uint32_t lo = 0;
    uint32_t hi = ch.count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (ch.keys[mid].time <= time)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

static zanim_trs sample(const struct zal_rig *rig, uint32_t bone, double time)
{
    zanim_channel ch = rig->channels[bone];
    if (ch.count == 0)
        return rig->bones[bone].bind;
    if (ch.count == 1)
        return ch.keys[0].pose;

    uint32_t upper = key_ceiling(ch, time);
    if (upper != 0 && upper < ch.count) {
        const zanim_key *a = &ch.keys[upper - 1];
        const zanim_key *b = &ch.keys[upper];
        return blend(a->pose, b->pose, (time - a->time) / (b->time - (double)a->time));
    }

    const zanim_key *first = &ch.keys[0];
    const zanim_key *last = &ch.keys[ch.count - 1];
    const double tail = rig->duration_s - last->time;
    const double elapsed = upper == 0 ? tail + time : time - last->time;
    return blend(last->pose, first->pose, elapsed / (tail + first->time));
}

struct pose_buffers {
    zanim_trs *display, *from, *target, *fade_from;
};

static struct pose_buffers buffers(struct zal_actor *actor)
{
    const size_t count = actor->rig->bone_count;
    return (struct pose_buffers){
        actor->storage, actor->storage + count, actor->storage + count * 2,
        actor->storage + count * 3,
    };
}

static uint32_t active_bones(const struct zal_rig *rig, enum zal_lod lod)
{
    return lod == ZAL_LOD_CULLED ? 0 : rig->tier_bones[lod];
}

static void change_tier(struct zal_actor *actor, struct pose_buffers poses,
                        uint32_t old_count, uint32_t count)
{
    uint32_t extent = old_count > count ? old_count : count;
    if (extent < actor->fade_bones)
        extent = actor->fade_bones;
    actor->fade_bones = extent;
    actor->fade_elapsed_s = 0.0;
    for (uint32_t i = 0; i < extent; ++i)
        poses.fade_from[i] = poses.display[i];
    for (uint32_t i = old_count; i < count; ++i) {
        zanim_trs bind = actor->rig->bones[i].bind;
        poses.from[i] = bind;
        poses.target[i] = bind;
    }
}

static void advance_fade(struct zal_actor *actor, double duration, double dt_s)
{
    if (dt_s >= duration - actor->fade_elapsed_s)
        actor->fade_elapsed_s = duration;
    else
        actor->fade_elapsed_s += dt_s;
}

static void evaluate(struct zal_actor *actor, struct pose_buffers poses,
                     uint32_t count, double tick_weight, bool immediate)
{
    const double time = fmod(actor->phase_s, actor->rig->duration_s);
    for (uint32_t i = 0; i < count; ++i) {
        zanim_trs target = sample(actor->rig, i, time);
        poses.from[i] = immediate ? target : blend(poses.from[i], poses.target[i], tick_weight);
        poses.target[i] = target;
    }
    actor->tick_age = 0;
}

static void render(struct zal_actor *actor, struct pose_buffers poses,
                   uint32_t count, double tick_weight, double fade_duration)
{
    double weight = 1.0;
    if (actor->fade_bones && fade_duration > actor->fade_elapsed_s) {
        double t = actor->fade_elapsed_s / fade_duration;
        weight = t * t * (3.0 - 2.0 * t);
    }
    for (uint32_t i = 0; i < count; ++i)
        poses.display[i] = blend(poses.from[i], poses.target[i], tick_weight);
    for (uint32_t i = 0; i < actor->fade_bones; ++i) {
        zanim_trs next = i < count ? poses.display[i] : actor->rig->bones[i].bind;
        poses.display[i] = blend(poses.fade_from[i], next, weight);
    }
    if (weight >= 1.0)
        actor->fade_bones = 0;
}

static void update_visible(struct zal_actor *actor, const struct zal_config *config,
                           enum zal_lod previous, bool resumed, uint64_t frame_index,
                           double dt_s, struct zal_frame_stats *stats)
{
    struct pose_buffers poses = buffers(actor);
    const uint32_t count = active_bones(actor->rig, actor->lod);
    const uint32_t old_count = active_bones(actor->rig, previous);
    const unsigned stride = strides[actor->lod];

    if (resumed) {
        /* Old visible poses can be stale after the actor has been hidden. */
        for (uint32_t i = count; i < actor->rig->bone_count; ++i)
            poses.display[i] = actor->rig->bones[i].bind;
    } else if (old_count && previous != actor->lod) {
        change_tier(actor, poses, old_count, count);
    } else {
        advance_fade(actor, config->blend_duration_s, dt_s);
    }

    if (actor->tick_age < stride)
        ++actor->tick_age;
    double tick_weight = (double)actor->tick_age / stride;

    /* All strides divide 2^64, so unsigned frame/actor wrap preserves the slot. */
    actor->evaluated = resumed || (frame_index + actor->actor_id) % stride == 0;
    if (actor->evaluated) {
        evaluate(actor, poses, count, tick_weight, resumed || stride == 1);
        tick_weight = stride == 1 ? 1.0 : 0.0;
        ++stats->actors_evaluated;
        stats->bones_evaluated += count;
    } else {
        ++stats->actors_interpolated;
    }
    render(actor, poses, count, tick_weight, config->blend_duration_s);
}

static void step_actor(struct zal_actor *actor, const struct zal_config *config,
                       struct zal_view view, uint64_t frame_index, double dt_s,
                       struct zal_frame_stats *stats)
{
    const enum zal_lod previous = actor->lod;
    actor->phase_s += dt_s;
    actor->lod = select_lod(config, previous, view);
    actor->ik_enabled = actor->lod == ZAL_LOD0_HERO
        || (actor->lod == ZAL_LOD1_NEAR && config->near_ik);

    if (actor->lod == ZAL_LOD_CULLED) {
        actor->evaluated = false;
        actor->fade_bones = 0;
        ++stats->actors_culled;
    } else {
        const bool resumed = actor->started && previous == ZAL_LOD_CULLED;
        update_visible(actor, config, previous, resumed,
                       frame_index, dt_s, stats);
    }
    actor->started = true;
}

enum zcontract_err zal_step(const struct zal_config *config, uint64_t frame_index,
                           double dt_s, struct zal_actor *actors, size_t actor_count,
                           const struct zal_view *views, size_t view_count,
                           struct zal_frame_stats *out)
{
    struct zal_frame_stats stats = {.actors_total = actor_count};
    enum zcontract_err error = zal_validate_frame(config, dt_s, actors, actor_count,
                                                 views, view_count, out,
                                                 &stats.bones_full_equivalent);
    if (error != ZCONTRACT_OK)
        return error;
    for (size_t i = 0; i < actor_count; ++i)
        step_actor(&actors[i], config, views[i], frame_index, dt_s, &stats);
    *out = stats;
    return ZCONTRACT_OK;
}
