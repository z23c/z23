/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEDITDIFF_H
#define ZEDITDIFF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zcontract/zcontract.h"
#include "zscene/zscene.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ZED_ROOT_ID UINT64_C(0)
#define ZED_NAME_CAPACITY 64u
#define ZED_PROP_KEY_CAPACITY 64u
#define ZED_PROPS_PER_ENTITY 16u

enum zed_op_kind {
    ZED_OP_ADD_ENTITY = 1,
    ZED_OP_REMOVE_ENTITY = 2,
    ZED_OP_REPARENT = 3,
    ZED_OP_TRANSFORM = 4,
    ZED_OP_SET_MATERIAL = 5,
    ZED_OP_SET_PROP = 6,
    ZED_OP_REMOVE_PROP = 7
};

struct zed_transform {
    double position[3];
    double rotation[4];
    double scale[3];
};

struct zed_bounds {
    double min[3];
    double max[3];
};

struct zed_property {
    char key[ZED_PROP_KEY_CAPACITY];
    enum zscene_prop_type type;
    union zscene_prop_value value;
};

struct zed_entity {
    uint64_t id;
    uint64_t parent_id;
    uint32_t kind;
    char name[ZED_NAME_CAPACITY];
    struct zcontract_asset_id asset_id;
    struct zed_transform trs;
    uint64_t material_id;
    struct zed_bounds bounds;
    uint64_t flags;
    uint32_t prop_count;
    struct zed_property props[ZED_PROPS_PER_ENTITY];
};

struct zed_world {
    struct zed_entity *entities;
    size_t entity_count;
    size_t entity_capacity;
};

struct zed_epsilon {
    double pos_eps;
    double rot_eps;
    double scale_eps;
};

struct zed_op {
    uint64_t entity_id;
    enum zed_op_kind kind;
    char prop_key[ZED_PROP_KEY_CAPACITY];
    struct zed_entity entity;
    uint64_t old_parent;
    uint64_t new_parent;
    struct zed_transform old_trs;
    struct zed_transform new_trs;
    uint64_t old_material;
    uint64_t new_material;
    struct zed_property old_prop;
    struct zed_property new_prop;
    bool old_prop_present;
};

struct zed_diff_summary {
    size_t added;
    size_t removed;
    size_t moved;
    size_t reparented;
    size_t material_changes;
    size_t prop_changes;
};

struct zed_diff {
    struct zed_op *ops;
    size_t op_capacity;
    size_t total_ops;
    size_t returned_ops;
    bool truncated;
    struct zed_diff_summary summary;
    uint64_t digest;
};

/* The caller initializes out->ops and out->op_capacity. All operations are
 * counted and hashed even when only a prefix fits. Rotation is w,x,y,z. */
enum zcontract_err zed_compute_diff(const struct zed_world *before,
                                    const struct zed_world *after,
                                    const struct zed_epsilon *epsilon,
                                    struct zed_diff *out);

/* Application is transactional and emits entities and properties in canonical
 * key order. The destination array may not alias any input storage. */
enum zcontract_err zed_apply_diff(const struct zed_world *before,
                                  const struct zed_diff *diff,
                                  struct zed_world *out_world);

/* The caller initializes out->ops and out->op_capacity. In-place inversion is
 * rejected. The inverse is complete, canonically sorted, and newly hashed. */
enum zcontract_err zed_invert_diff(const struct zed_diff *diff,
                                   struct zed_diff *out);

/* needed_len excludes the terminating null. Truncation is a successful result;
 * capacity zero emits no bytes, and positive capacity always emits a null. */
enum zcontract_err zed_format_human(const struct zed_diff *diff,
                                    char *buf, size_t capacity,
                                    size_t *needed_len);
enum zcontract_err zed_format_json(const struct zed_diff *diff,
                                   char *buf, size_t capacity,
                                   size_t *needed_len);

/* Entity and property array order is ignored. All non-transform state and all
 * property values are exact; transforms use the supplied component epsilons. */
enum zcontract_err zed_world_equal(const struct zed_world *a,
                                   const struct zed_world *b,
                                   const struct zed_epsilon *epsilon,
                                   bool *out_equal);

#ifdef __cplusplus
}
#endif

#endif
