/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRIGEDIT_H
#define ZRIGEDIT_H

#include <stddef.h>
#include <stdint.h>

#define ZRG_NO_BONE (-1)
#define ZRG_NAME_CAPACITY 32
#define ZRG_INFLUENCES 4
#define ZRG_WEIGHT_EPSILON 1e-6f

typedef enum {
    ZRG_OK, ZRG_E_ARG, ZRG_E_CAPACITY, ZRG_E_INDEX, ZRG_E_REST, ZRG_E_LIMITS,
    ZRG_E_HIERARCHY, ZRG_E_CYCLE, ZRG_E_MIRROR, ZRG_E_WEIGHT, ZRG_E_INVALID_RIG,
    ZRG_E_EMPTY
} zrg_status;

typedef struct {
    uint32_t bone_id;
    int32_t parent_index;         /* ZRG_NO_BONE for the sole root. */
    char name[ZRG_NAME_CAPACITY]; /* Display label, up to 32 bytes. */
    float local_pos[3];          /* Metres, +Y up. */
    float local_quat_xyzw[4];
    float swing_limit_rad[2];
    float twist_min_rad, twist_max_rad; /* Radians about the bone's local X axis. */
    int32_t mirror_partner_index; /* Reciprocal index or ZRG_NO_BONE. */
} zrg_bone;

typedef struct {
    uint32_t bone_idx[ZRG_INFLUENCES];
    float weight[ZRG_INFLUENCES];
} zrg_vert_weights;

typedef struct {
    zrg_bone *bones;
    size_t bone_count;
    zrg_vert_weights *vertices; /* May be null when vertex_count is zero. */
    size_t vertex_count;
} zrg_rig;

typedef struct {
    size_t hierarchy_errors; /* Zero for a single connected tree, otherwise one. */
    size_t rest_errors, limit_errors, weight_errors; /* Counts of bones or vertices. */
    size_t symmetry_errors; /* Broken links and mismatching pairs. */
    double max_symmetry_err_m; /* Euclidean error of reflected local offsets. */
} zrg_validation_report;

typedef struct {
    size_t repaired_vertices; /* Count of changed vertex records. */
    double max_before_drift; /* Largest absolute difference from a raw sum of one. */
} zrg_weight_report;

/* Initialize before use. Treat these fields as private. The rig arrays, this
 * object, storage, and other outputs must be mutually disjoint. Keep the
 * arrays alive and edit them exclusively through this history while it is in use. */
typedef struct {
    zrg_rig rig;
    unsigned char *storage;
    size_t snapshot_size, capacity, count, cursor;
} zrg_history;

const char *zrg_status_string(zrg_status status);

/* A snapshot costs bone_count * sizeof(zrg_bone) plus vertex_count *
 * sizeof(zrg_vert_weights) bytes. Returns zero for invalid dimensions. */
size_t zrg_snapshot_size(const zrg_rig *rig);
zrg_status zrg_history_init(zrg_history *history, const zrg_rig *rig,
                            unsigned char *storage, size_t storage_size);

/* Fills the report for a readable rig, including when integrity checks fail. */
zrg_status zrg_validate(const zrg_rig *rig, zrg_validation_report *report);

zrg_status zrg_set_bone_rest(zrg_history *history, uint32_t bone,
                             const float pos[3], const float quat[4]);
/* Twist bounds are measured about the bone's local X axis. */
zrg_status zrg_set_joint_limits(zrg_history *history, uint32_t bone,
                               const float swing[2], float twist_min, float twist_max);
/* Preserve the local pose and bone order. The root cannot be reassigned. */
zrg_status zrg_reparent_bone(zrg_history *history, uint32_t bone, uint32_t new_parent);

/* Select distinct source bones, at most one per pair. The index list must
 * remain disjoint from the rig arrays and history storage. Limits are copied
 * in the partner's mirrored joint frame. Reflection across the sagittal YZ
 * plane maps (x, y, z, w) to (x, -y, -z, w) and preserves the signed twist
 * angle about local X, the plane's normal axis. */
zrg_status zrg_mirror_side(zrg_history *history, const uint32_t *sources,
                          size_t source_count);

/* Discard weights below ZRG_WEIGHT_EPSILON (1e-6). When rescaling is needed,
 * also discard weights below pre_sum * ZRG_WEIGHT_EPSILON, where pre_sum is
 * the sum after the first cutoff. Sort stably and normalize. Every surviving
 * weight is at least ZRG_WEIGHT_EPSILON. Empty sets fall back to the sole root.
 * Zero slots keep valid indices. */
zrg_status zrg_normalize_weights(zrg_history *history, zrg_weight_report *report);

zrg_status zrg_undo(zrg_history *history);
zrg_status zrg_redo(zrg_history *history);

#endif
