/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsi_internal.h"

static bool zsi_summary_prefixes(const char *const *prefixes, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (!zsi_prefix_valid(prefixes[i], ZSCENE_NAME_MAX + 1u))
            return false;
    return true;
}

static bool zsi_summary_disjoint(const struct zscene *s,
    const char *const *prefixes, size_t prefix_count,
    const struct zsi_prefix_count *counts, const struct zsi_tag_count *tags,
    size_t tag_capacity, const struct zsi_summary *out)
{
    size_t cb = prefix_count * sizeof *counts;
    size_t tb = tag_capacity * sizeof *tags;
    return zsi_scene_output(s, out, sizeof *out) &&
           zsi_scene_output(s, counts, cb) && zsi_scene_output(s, tags, tb) &&
           zsi_disjoint(out, sizeof *out, counts, cb) &&
           zsi_disjoint(out, sizeof *out, tags, tb) &&
           zsi_disjoint(counts, cb, tags, tb) &&
           zsi_disjoint(prefixes, prefix_count * sizeof *prefixes, counts, cb);
}

static enum zcontract_err zsi_summary_args(const struct zscene *s,
    const char *const *prefixes, size_t prefix_count,
    const struct zsi_prefix_count *counts, const struct zsi_tag_count *tags,
    size_t tag_capacity, const struct zsi_summary *out)
{
    if (!out || (prefix_count && (!prefixes || !counts)) ||
        (tag_capacity && !tags) || prefix_count > SIZE_MAX / sizeof *counts ||
        tag_capacity > SIZE_MAX / sizeof *tags)
        return ZCONTRACT_INVALID_ARG;
    if (!zsi_summary_prefixes(prefixes, prefix_count))
        return ZCONTRACT_INVALID_ARG;
    if (!zsi_scene_valid(s))
        return ZCONTRACT_CORRUPT;
    if (!zsi_summary_disjoint(s, prefixes, prefix_count, counts, tags,
                              tag_capacity, out))
        return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

static void zsi_include_position(struct zsi_summary *summary,
                                 const struct zsi_raw_trs *world)
{
    if (!summary->has_world_aabb) {
        for (size_t a = 0; a < 3u; ++a) {
            (&summary->world_aabb.min.x)[a] = world->pos[a];
            (&summary->world_aabb.max.x)[a] = world->pos[a];
        }
        summary->has_world_aabb = true;
        return;
    }
    for (size_t a = 0; a < 3u; ++a) {
        float *low = (&summary->world_aabb.min.x)[a] > world->pos[a] ?
                     &(&summary->world_aabb.min.x)[a] : NULL;
        if (low)
            *low = world->pos[a];
        if ((&summary->world_aabb.max.x)[a] < world->pos[a])
            (&summary->world_aabb.max.x)[a] = world->pos[a];
    }
}

static void zsi_prefix_hit(const struct zsi_raw_node *node,
    const char *const *prefixes, size_t prefix_count,
    struct zsi_prefix_count *counts)
{
    for (size_t i = 0; i < prefix_count; ++i) {
        size_t length = strlen(prefixes[i]);
        if (strncmp(node->name, prefixes[i], length) == 0)
            ++counts[i].count;
    }
}

static void zsi_summary_hierarchy(const struct zscene *s, uint32_t i,
    const char *const *prefixes, size_t prefix_count,
    struct zsi_prefix_count *counts, struct zsi_summary *summary)
{
    struct zsi_raw_node node = zsi_raw_node(s, i);
    bool first = summary->total_nodes == 0;
    ++summary->total_nodes;
    if (node.parent == ZSI_NIL)
        ++summary->root_count;
    uint32_t depth = zsi_depth(s, i);
    if (first || depth > summary->max_depth) {
        summary->max_depth = depth;
        summary->deepest_node = zsi_handle_at(s, i);
    }
    uint32_t branch = zsi_branch_size(s, i);
    if (branch > summary->largest_branch_size) {
        summary->largest_branch_size = branch;
        summary->largest_branch_node = zsi_handle_at(s, i);
    }
    zsi_include_position(summary, &node.world);
    zsi_prefix_hit(&node, prefixes, prefix_count, counts);
}

static bool zsi_tag_first(const struct zscene *s, uint32_t owner,
                          const char *value)
{
    for (uint32_t i = 0; i < owner; ++i) {
        struct zsi_raw_prop prop;
        if (zsi_raw_node(s, i).alive && zsi_prop_find(s, i, "kind", &prop) &&
            prop.type == ZSCENE_PROP_STR && strcmp(prop.value.str, value) == 0)
            return false;
    }
    return true;
}

static void zsi_tag_hit(const struct zscene *s, uint32_t owner,
    struct zsi_tag_count *tags, size_t capacity, const char *value,
    struct zsi_summary *summary)
{
    for (uint32_t i = 0; i < summary->tag_count; ++i) {
        if (strcmp(tags[i].value, value) == 0) {
            ++tags[i].count;
            return;
        }
    }
    if (!zsi_tag_first(s, owner, value))
        return;
    ++summary->total_tags;
    if (summary->tag_count == capacity) {
        summary->tags_truncated = true;
        return;
    }
    struct zsi_tag_count *tag = &tags[summary->tag_count++];
    memset(tag, 0, sizeof *tag);
    memcpy(tag->value, value, strlen(value) + 1u);
    tag->count = 1;
}

static void zsi_summary_properties(const struct zscene *s, uint32_t i,
    struct zsi_tag_count *tags, size_t tag_capacity,
    struct zsi_summary *summary)
{
    uint32_t current = zsi_raw_node(s, i).prop_head;
    while (current != ZSI_NIL) {
        struct zsi_raw_prop prop = zsi_raw_prop(s, current);
        ++summary->property_count;
        if (strcmp(prop.name, "kind") == 0 && prop.type == ZSCENE_PROP_STR)
            zsi_tag_hit(s, i, tags, tag_capacity, prop.value.str, summary);
        current = prop.next;
    }
}

static void zsi_sort_tags(struct zsi_tag_count *tags, uint32_t count)
{
    for (uint32_t i = 1; i < count; ++i) {
        struct zsi_tag_count item = tags[i];
        uint32_t j = i;
        while (j && strcmp(tags[j - 1u].value, item.value) > 0) {
            tags[j] = tags[j - 1u];
            --j;
        }
        tags[j] = item;
    }
}

enum zcontract_err zsi_summarize(const struct zscene *scene,
    const char *const *prefixes, size_t prefix_count,
    struct zsi_prefix_count *prefix_counts,
    struct zsi_tag_count *tags, size_t tag_capacity,
    struct zsi_summary *out)
{
    enum zcontract_err status = zsi_summary_args(scene, prefixes, prefix_count,
        prefix_counts, tags, tag_capacity, out);
    if (status != ZCONTRACT_OK)
        return status;
    struct zsi_summary summary = {0};
    for (size_t i = 0; i < prefix_count; ++i) {
        memset(&prefix_counts[i], 0, sizeof prefix_counts[i]);
        memcpy(prefix_counts[i].prefix, prefixes[i], strlen(prefixes[i]) + 1u);
    }
    for (uint32_t i = 0; i < scene->max_nodes; ++i) {
        if (!zsi_raw_node(scene, i).alive)
            continue;
        zsi_summary_hierarchy(scene, i, prefixes, prefix_count, prefix_counts,
                              &summary);
        zsi_summary_properties(scene, i, tags, tag_capacity, &summary);
    }
    zsi_sort_tags(tags, summary.tag_count);
    *out = summary;
    return ZCONTRACT_OK;
}
