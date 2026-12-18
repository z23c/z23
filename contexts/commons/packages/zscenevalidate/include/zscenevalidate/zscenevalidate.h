/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSCENEVALIDATE_H
#define ZSCENEVALIDATE_H

#include "zassetgraph/zassetgraph.h"
#include "zcollision/zcollision.h"
#include "zcontract/zcontract.h"
#include "zscene/zscene.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum zsv_rule_id {
    ZSV_NON_FINITE_TRANSFORM = 0,
    ZSV_DEGENERATE_SCALE_OR_QUAT = 1,
    ZSV_MISSING_ASSET_REF = 2,
    ZSV_DANGLING_LINK = 3,
    ZSV_EXCESSIVE_DEPTH = 4,
    ZSV_OUT_OF_WORLD_BOUNDS = 5,
    ZSV_SOLID_OVERLAP_ANOMALY = 6,
    ZSV_FLOATING_PROP_WARNING = 7,
    ZSV_RULE_COUNT = 8
};

enum zsv_severity {
    ZSV_WARNING = 0,
    ZSV_ERROR = 1
};

enum zsv_rule_mask {
    ZSV_MASK_NON_FINITE_TRANSFORM = 1u << ZSV_NON_FINITE_TRANSFORM,
    ZSV_MASK_DEGENERATE_SCALE_OR_QUAT = 1u << ZSV_DEGENERATE_SCALE_OR_QUAT,
    ZSV_MASK_MISSING_ASSET_REF = 1u << ZSV_MISSING_ASSET_REF,
    ZSV_MASK_DANGLING_LINK = 1u << ZSV_DANGLING_LINK,
    ZSV_MASK_EXCESSIVE_DEPTH = 1u << ZSV_EXCESSIVE_DEPTH,
    ZSV_MASK_OUT_OF_WORLD_BOUNDS = 1u << ZSV_OUT_OF_WORLD_BOUNDS,
    ZSV_MASK_SOLID_OVERLAP_ANOMALY = 1u << ZSV_SOLID_OVERLAP_ANOMALY,
    ZSV_MASK_FLOATING_PROP_WARNING = 1u << ZSV_FLOATING_PROP_WARNING,
    ZSV_RULE_ALL = (1u << ZSV_RULE_COUNT) - 1u
};

struct zsv_issue {
    enum zsv_rule_id rule_id;
    enum zsv_severity severity;
    zscene_node_t primary_node;
    uint64_t secondary_node_or_asset;
    double measured_value;
};

struct zsv_report {
    uint64_t total_issues;
    uint64_t total_errors;
    uint64_t total_warnings;
    size_t returned_issues;
    bool truncated;
    bool valid;
};

struct zsv_config {
    uint32_t rule_mask;
    uint32_t max_depth;
    struct zcol_aabb world_bounds;
    float min_abs_scale;
    float max_abs_scale;
    float quat_tolerance;
    float max_penetration;
    float floating_height;
};

struct zsv_asset_ref {
    zscene_node_t node;
    uint32_t asset_id;
};

enum zsv_link_kind {
    ZSV_LINK_DOOR = 0,
    ZSV_LINK_PORTAL = 1,
    ZSV_LINK_SEAT = 2,
    ZSV_LINK_PARENT_BINDING = 3
};

struct zsv_link {
    zscene_node_t node;
    zscene_node_t target;
    enum zsv_link_kind kind;
};

enum {
    ZSV_COLLIDER_STATIC_SOLID = 1,
    ZSV_COLLIDER_GROUNDED_PROP = 2
};

struct zsv_collider {
    zscene_node_t node;
    struct zcol_aabb bounds;
    uint32_t flags;
};

/* nodes must contain every live scene handle exactly once. Array pointers may
 * be null only when their corresponding count is zero. */
struct zsv_world {
    const struct zscene *scene;
    const zag_dag *assets;
    const zscene_node_t *nodes;
    size_t node_count;
    const struct zsv_asset_ref *asset_refs;
    size_t asset_ref_count;
    const struct zsv_link *links;
    size_t link_count;
    const struct zsv_collider *colliders;
    size_t collider_count;
};

struct zsv_config zsv_config_default(void);

/* Findings return ZCONTRACT_OK. Invalid arguments, aliased outputs, stale
 * roster/table owners, and corrupt hierarchies fail closed with a zcontract
 * error. Failures after output alias validation produce an empty invalid
 * report. A null issues pointer requires zero capacity. Retained issues are
 * the canonical prefix when truncation occurs. */
enum zcontract_err zsv_validate(const struct zsv_world *world,
                                const struct zsv_config *config,
                                struct zsv_issue *issues,
                                size_t issue_capacity,
                                struct zsv_report *report);

const char *zsv_rule_name(enum zsv_rule_id rule);
enum zsv_severity zsv_rule_severity(enum zsv_rule_id rule);

/* Canonical field-by-field uint64_t fingerprint of a report and its issues. */
enum zcontract_err zsv_digest(const struct zsv_issue *issues,
                              size_t issue_count,
                              const struct zsv_report *report,
                              uint64_t *digest_out);

#ifdef __cplusplus
}
#endif

#endif
