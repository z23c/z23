/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSCENEINSPECT_H
#define ZSCENEINSPECT_H

#include "zcollision/zcollision.h"
#include "zcontract/zcontract.h"
#include "zscene/zscene.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZSI_ALL_DEPTHS UINT32_MAX
#define ZSI_DIFF_KIND_COUNT 5u

/* All functions are read-only. Every output is caller-owned and disjoint from
 * scene storage and every other output. Invalid arguments and stale handles
 * leave outputs unchanged. */
struct zsi_trs {
    float position[3];
    float rotation[4];
    float scale[3];
};

struct zsi_node_record {
    zscene_node_t handle;
    zscene_node_t parent;
    uint32_t depth;
    uint32_t child_count;
    uint32_t property_count;
    char name[ZSCENE_NAME_MAX + 1];
    struct zsi_trs world;
};

struct zsi_tag_count {
    char value[ZSCENE_PROP_STR_MAX + 1];
    uint32_t count;
};

struct zsi_prefix_count {
    char prefix[ZSCENE_NAME_MAX + 1];
    uint32_t count;
};

struct zsi_summary {
    uint32_t total_nodes;
    uint32_t root_count;
    uint32_t max_depth;
    uint32_t property_count;
    struct zcol_aabb world_aabb;
    bool has_world_aabb;
    zscene_node_t deepest_node;
    zscene_node_t largest_branch_node;
    uint32_t largest_branch_size;
    uint32_t tag_count;
    uint32_t total_tags;
    bool tags_truncated;
};

/* Tags are the distinct string values of the property named "kind". Stored
 * tags are sorted by strict ASCII order. A short tag array is a bounded view,
 * not an error; total_tags remains exact and tags_truncated is set. Prefixes
 * are applied to node names and reported in caller-supplied order. */
enum zcontract_err zsi_summarize(const struct zscene *scene,
    const char *const *prefixes, size_t prefix_count,
    struct zsi_prefix_count *prefix_counts,
    struct zsi_tag_count *tags, size_t tag_capacity,
    struct zsi_summary *out);

enum zsi_query_flag {
    ZSI_QUERY_NAME_PREFIX = 1u,
    ZSI_QUERY_PROPERTY_KEY = 2u,
    ZSI_QUERY_AABB = 4u,
    ZSI_QUERY_SPHERE = 8u
};

struct zsi_query_filter {
    uint64_t cursor;
    size_t limit;
    uint32_t max_depth;
    uint32_t flags;
    const char *name_prefix;
    const char *property_key;
    struct zcol_aabb aabb;
    struct zcol_sphere sphere;
};

struct zsi_page {
    size_t count;
    uint64_t next_cursor;
    uint32_t total_matches;
    bool more;
};

struct zsi_query_filter zsi_query_defaults(void);

/* Canonical slot order is stable for an unchanged scene. cursor and
 * next_cursor are slot positions in [0, max_nodes]. Spatial filters test the
 * node's world position as an inclusive point. Combined filters use AND. */
enum zcontract_err zsi_query(const struct zscene *scene,
    const struct zsi_query_filter *filter, struct zsi_node_record *rows,
    size_t row_capacity, struct zsi_page *out);

struct zsi_property {
    char name[ZSCENE_PROP_NAME_MAX + 1];
    enum zscene_prop_type type;
    union zscene_prop_value value;
};

/* A short property or child array returns ZCONTRACT_CAPACITY before writing
 * any output. Capacities must be nonzero even for nodes with no such items. */
enum zcontract_err zsi_inspect_node(const struct zscene *scene,
    zscene_node_t node, struct zsi_node_record *record, struct zsi_trs *local,
    struct zsi_property *properties, size_t property_capacity,
    zscene_node_t *children, size_t child_capacity);

enum zsi_diff_kind {
    ZSI_DIFF_ADDED,
    ZSI_DIFF_REMOVED,
    ZSI_DIFF_REPARENTED,
    ZSI_DIFF_TRANSFORM_CHANGED,
    ZSI_DIFF_PROP_CHANGED
};

struct zsi_node_state {
    bool present;
    zscene_node_t parent;
    struct zsi_trs local;
    struct zsi_trs world;
};

struct zsi_property_state {
    bool present;
    enum zscene_prop_type type;
    union zscene_prop_value value;
};

struct zsi_diff_entry {
    enum zsi_diff_kind kind;
    zscene_node_t node;
    char name[ZSCENE_NAME_MAX + 1];
    struct zsi_node_state before;
    struct zsi_node_state after;
    char property_name[ZSCENE_PROP_NAME_MAX + 1];
    struct zsi_property_state before_property;
    struct zsi_property_state after_property;
};

struct zsi_diff_result {
    size_t count;
    size_t total;
    size_t counts[ZSI_DIFF_KIND_COUNT];
    bool truncated;
    uint64_t digest;
};

/* Handles identify corresponding nodes. Transform changes compare local TRS;
 * added and removed nodes do not emit separate transform or property entries.
 * The first entries in canonical traversal order are retained when bounded.
 * The counts and FNV-1a digest cover the complete unbounded diff. */
enum zcontract_err zsi_diff(const struct zscene *before,
    const struct zscene *after, struct zsi_diff_entry *entries,
    size_t entry_capacity, struct zsi_diff_result *out);

/* Deterministic JSON with nine-significant-digit, locale-independent floats.
 * out_required excludes the terminating null. A short nonempty buffer receives
 * a truncated null-terminated prefix and ZCONTRACT_CAPACITY. Zero capacity is
 * invalid and changes nothing. */
enum zcontract_err zsi_format_summary(const struct zsi_summary *summary,
    const struct zsi_prefix_count *prefix_counts, size_t prefix_count,
    const struct zsi_tag_count *tags, char *buffer, size_t capacity,
    size_t *out_len, size_t *out_required);

#ifdef __cplusplus
}
#endif

#endif
