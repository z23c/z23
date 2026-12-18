/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsi_internal.h"

static bool zsi_aabb_valid(struct zcol_aabb box)
{
    const float *low = &box.min.x;
    const float *high = &box.max.x;
    for (size_t i = 0; i < 3u; ++i)
        if (!isfinite(low[i]) || !isfinite(high[i]) || low[i] > high[i])
            return false;
    return true;
}

static bool zsi_filter_valid(const struct zsi_query_filter *filter)
{
    if (!filter || !filter->limit ||
        (filter->flags & ~(ZSI_QUERY_NAME_PREFIX | ZSI_QUERY_PROPERTY_KEY |
                          ZSI_QUERY_AABB | ZSI_QUERY_SPHERE)))
        return false;
    if ((filter->flags & ZSI_QUERY_NAME_PREFIX) &&
        !zsi_prefix_valid(filter->name_prefix, ZSCENE_NAME_MAX + 1u))
        return false;
    if ((filter->flags & ZSI_QUERY_PROPERTY_KEY) &&
        !zsi_prefix_valid(filter->property_key, ZSCENE_PROP_NAME_MAX + 1u))
        return false;
    if ((filter->flags & ZSI_QUERY_AABB) && !zsi_aabb_valid(filter->aabb))
        return false;
    if (filter->flags & ZSI_QUERY_SPHERE) {
        const float *center = &filter->sphere.center.x;
        if (!zsi_floats_finite(center, 3u))
            return false;
        if (!isfinite(filter->sphere.radius) || filter->sphere.radius < 0.0f)
            return false;
    }
    return true;
}

static bool zsi_spatial_match(const struct zsi_query_filter *filter,
                              const float position[3])
{
    if (filter->flags & ZSI_QUERY_AABB) {
        const float *low = &filter->aabb.min.x;
        const float *high = &filter->aabb.max.x;
        for (size_t a = 0; a < 3u; ++a)
            if (position[a] < low[a] || position[a] > high[a])
                return false;
    }
    if (filter->flags & ZSI_QUERY_SPHERE) {
        const float *center = &filter->sphere.center.x;
        double squared = 0.0;
        for (size_t a = 0; a < 3u; ++a) {
            double delta = (double)position[a] - center[a];
            squared += delta * delta;
        }
        double radius = filter->sphere.radius;
        if (squared > radius * radius)
            return false;
    }
    return true;
}

static bool zsi_query_match(const struct zscene *s, uint32_t i,
                            const struct zsi_query_filter *filter)
{
    struct zsi_raw_node node = zsi_raw_node(s, i);
    if (zsi_depth(s, i) > filter->max_depth)
        return false;
    if ((filter->flags & ZSI_QUERY_NAME_PREFIX) &&
        strncmp(node.name, filter->name_prefix, strlen(filter->name_prefix)) != 0)
        return false;
    if (filter->flags & ZSI_QUERY_PROPERTY_KEY) {
        struct zsi_raw_prop prop;
        if (!zsi_prop_find(s, i, filter->property_key, &prop))
            return false;
    }
    return zsi_spatial_match(filter, node.world.pos);
}

static enum zcontract_err zsi_query_args(const struct zscene *s,
    const struct zsi_query_filter *filter, const struct zsi_node_record *rows,
    size_t row_capacity, const struct zsi_page *out)
{
    if (!zsi_filter_valid(filter) || !rows || !out ||
        row_capacity < filter->limit || row_capacity > SIZE_MAX / sizeof *rows)
        return ZCONTRACT_INVALID_ARG;
    if (!zsi_scene_valid(s))
        return ZCONTRACT_CORRUPT;
    if (filter->cursor > s->max_nodes)
        return ZCONTRACT_OUT_OF_RANGE;
    size_t bytes = row_capacity * sizeof *rows;
    if (!zsi_scene_output(s, rows, bytes) || !zsi_scene_output(s, out, sizeof *out) ||
        !zsi_disjoint(rows, bytes, out, sizeof *out))
        return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

enum zcontract_err zsi_query(const struct zscene *scene,
    const struct zsi_query_filter *filter, struct zsi_node_record *rows,
    size_t row_capacity, struct zsi_page *out)
{
    enum zcontract_err status = zsi_query_args(scene, filter, rows, row_capacity, out);
    if (status != ZCONTRACT_OK)
        return status;
    struct zsi_page page = {.next_cursor = scene->max_nodes};
    for (uint32_t i = 0; i < scene->max_nodes; ++i) {
        if (!zsi_raw_node(scene, i).alive || !zsi_query_match(scene, i, filter))
            continue;
        ++page.total_matches;
        if (i < filter->cursor)
            continue;
        if (page.count == filter->limit) {
            page.more = true;
            continue;
        }
        zsi_fill_record(scene, i, &rows[page.count++]);
        page.next_cursor = (uint64_t)i + 1u;
    }
    *out = page;
    return ZCONTRACT_OK;
}
