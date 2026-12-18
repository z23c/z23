/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZANIMLOD_H
#define ZANIMLOD_H

#include <zanim/zanim.h>
#include <zcontract/zcontract.h>

enum zal_lod {
    ZAL_LOD0_HERO,
    ZAL_LOD1_NEAR,
    ZAL_LOD2_MID,
    ZAL_LOD3_FAR,
    ZAL_LOD_CULLED
};

struct zal_threshold {
    double enter_dist_m;
    double min_coverage;
};

struct zal_config {
    struct zal_threshold tiers[ZAL_LOD_CULLED];
    double hysteresis;
    double blend_duration_s;
    bool near_ik;
};

struct zal_view {
    double distance_m;
    double coverage;
    bool visible;
};

/* The four prefixes retain all parents of the bones they contain.
 * Both asset arrays have bone_count entries. An empty channel uses bind pose. */
struct zal_rig {
    const zanim_bone *bones;
    const zanim_channel *channels;
    uint32_t bone_count;
    uint32_t tier_bones[ZAL_LOD_CULLED];
    double duration_s;
    uint32_t seal; /* Set by zal_rig_init. */
};

/* Read-only to the caller after initialization. pose is available while visible.
 * phase_s is elapsed clip time, including loops and time spent culled. */
struct zal_actor {
    const struct zal_rig *rig;
    const zanim_trs *pose;
    zanim_trs *storage;
    size_t storage_capacity;
    uint64_t actor_id;
    double phase_s;
    double fade_elapsed_s;
    uint32_t fade_bones;
    unsigned tick_age;
    enum zal_lod lod;
    bool started;
    bool ik_enabled;
    bool evaluated;
};

struct zal_frame_stats {
    size_t actors_total;
    size_t actors_evaluated;
    size_t actors_interpolated;
    size_t actors_culled;
    size_t bones_evaluated;
    size_t bones_full_equivalent;
};

/* Validate once, then keep the rig, bones, channels and keys immutable while in use.
 * The descriptor may equal out. Times are strictly ordered within [0, duration]. */
enum zcontract_err zal_rig_init(struct zal_rig *out, const struct zal_rig *descriptor);

/* Returns the required number of TRS elements, or zero for invalid size. */
size_t zal_pose_storage_count(uint32_t bone_count);
enum zcontract_err zal_actor_init(struct zal_actor *out, const struct zal_rig *rig,
                                 uint64_t actor_id, double initial_phase_s,
                                 zanim_trs *storage, size_t capacity);

/* Call once per displayed frame with consecutive frame indices. Coverage is the
 * fraction of screen area in [0,1]. Arrays have separate storage, and each
 * actor retains its own disjoint pose storage. Errors leave the entire frame unchanged. */
enum zcontract_err zal_step(const struct zal_config *config, uint64_t frame_index,
                           double dt_s, struct zal_actor *actors, size_t actor_count,
                           const struct zal_view *views, size_t view_count,
                           struct zal_frame_stats *out);

#endif
