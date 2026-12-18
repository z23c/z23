/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsv_internal.h"

#include <math.h>
#include <string.h>

struct zsv_span {
    const void *ptr;
    size_t bytes;
};

struct zsv_config zsv_config_default(void)
{
    return (struct zsv_config){
        .rule_mask = ZSV_RULE_ALL,
        .max_depth = 64,
        .world_bounds = {{-50.0f, -10.0f, -50.0f}, {50.0f, 20.0f, 50.0f}},
        .min_abs_scale = 1.0e-4f,
        .max_abs_scale = 1.0e4f,
        .quat_tolerance = 1.0e-3f,
        .max_penetration = 0.01f,
        .floating_height = 0.25f
    };
}

static bool zsv_aabb_ok(struct zcol_aabb box)
{
    return isfinite(box.min.x) && isfinite(box.min.y) && isfinite(box.min.z) &&
           isfinite(box.max.x) && isfinite(box.max.y) && isfinite(box.max.z) &&
           box.min.x <= box.max.x && box.min.y <= box.max.y &&
           box.min.z <= box.max.z;
}

bool zsv_config_ok(const struct zsv_config *config)
{
    return !(config->rule_mask & ~ZSV_RULE_ALL) &&
           zsv_aabb_ok(config->world_bounds) &&
           isfinite(config->min_abs_scale) && config->min_abs_scale >= 0.0f &&
           isfinite(config->max_abs_scale) && config->max_abs_scale >= 0.0f &&
           config->min_abs_scale <= config->max_abs_scale &&
           isfinite(config->quat_tolerance) && config->quat_tolerance >= 0.0f &&
           isfinite(config->max_penetration) && config->max_penetration >= 0.0f &&
           isfinite(config->floating_height) && config->floating_height >= 0.0f;
}

static enum zcontract_err zsv_span_set(struct zsv_span *span, const void *ptr,
                                       size_t count, size_t width)
{
    if (width && count > SIZE_MAX / width)
        return ZCONTRACT_OVERFLOW;
    span->ptr = ptr;
    span->bytes = count * width;
    if (span->bytes && !ptr)
        return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

static bool zsv_span_overlap(struct zsv_span a, struct zsv_span b)
{
    if (!a.bytes || !b.bytes)
        return false;
    uintptr_t ap = (uintptr_t)a.ptr;
    uintptr_t bp = (uintptr_t)b.ptr;
    if (a.bytes - 1 > UINTPTR_MAX - ap || b.bytes - 1 > UINTPTR_MAX - bp)
        return true;
    return ap < bp + b.bytes && bp < ap + a.bytes;
}

static enum zcontract_err zsv_collect_aliases(const struct zsv_world *world,
                                               const struct zsv_config *config,
                                               struct zsv_span inputs[12])
{
    const struct zscene *scene = world->scene;
    const zag_dag *graph = world->assets;
    const struct {
        const void *ptr;
        size_t count;
        size_t width;
    } specs[12] = {
        {world, 1, sizeof *world},
        {config, 1, sizeof *config},
        {scene, 1, sizeof *scene},
        {graph, 1, sizeof *graph},
        {world->nodes, world->node_count, sizeof *world->nodes},
        {world->asset_refs, world->asset_ref_count, sizeof *world->asset_refs},
        {world->links, world->link_count, sizeof *world->links},
        {world->colliders, world->collider_count, sizeof *world->colliders},
        {scene->storage, 1, scene->storage_bytes},
        {graph->nodes, graph->max_nodes, sizeof *graph->nodes},
        {graph->arcs, graph->max_arcs, sizeof *graph->arcs},
        {graph->work, 1, graph->work_bytes},
    };
    for (size_t i = 0; i < 12; i++) {
        enum zcontract_err err =
            zsv_span_set(&inputs[i], specs[i].ptr, specs[i].count, specs[i].width);
        if (err != ZCONTRACT_OK)
            return err;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zsv_output_alias_ok(const struct zsv_world *world,
                                       const struct zsv_config *config,
                                       const struct zsv_issue *issues,
                                       size_t issue_capacity,
                                       const struct zsv_report *report)
{
    struct zsv_span outputs[2];
    struct zsv_span inputs[12];
    enum zcontract_err err = zsv_span_set(&outputs[0], report, 1, sizeof *report);
    if (err != ZCONTRACT_OK)
        return err;
    err = zsv_span_set(&outputs[1], issues, issue_capacity, sizeof *issues);
    if (err != ZCONTRACT_OK)
        return err;
    err = zsv_collect_aliases(world, config, inputs);
    if (err != ZCONTRACT_OK)
        return err;
    if (zsv_span_overlap(outputs[0], outputs[1]))
        return ZCONTRACT_INVALID_ARG;
    for (size_t i = 0; i < 2; i++)
        for (size_t j = 0; j < 12; j++)
            if (zsv_span_overlap(outputs[i], inputs[j]))
                return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

static enum zcontract_err zsv_roster_ok(const struct zsv_world *world)
{
    const struct zscene *scene = world->scene;
    if (!scene->magic || !scene->storage || !scene->max_nodes ||
        scene->live_nodes != zscene_node_count(scene))
        return ZCONTRACT_CORRUPT;
    if (world->node_count != zscene_node_count(scene))
        return ZCONTRACT_INVALID_ARG;
    for (size_t i = 0; i < world->node_count; i++) {
        if (!zscene_node_exists(scene, world->nodes[i]))
            return ZCONTRACT_STALE_HANDLE;
        for (size_t j = 0; j < i; j++)
            if (world->nodes[i] == world->nodes[j])
                return ZCONTRACT_INVALID_ARG;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err zsv_graph_ok(const zag_dag *graph)
{
    zag_asset asset;
    zag_status status = zag_find_node(graph, 0, &asset);
    if (status == ZAG_OK || status == ZAG_ERR_RANGE ||
        status == ZAG_ERR_NOT_FOUND)
        return ZCONTRACT_OK;
    return ZCONTRACT_CORRUPT;
}

static enum zcontract_err zsv_tables_ok(const struct zsv_world *world)
{
    for (size_t i = 0; i < world->asset_ref_count; i++)
        if (!zscene_node_exists(world->scene, world->asset_refs[i].node))
            return ZCONTRACT_STALE_HANDLE;
    for (size_t i = 0; i < world->link_count; i++) {
        if ((unsigned)world->links[i].kind > ZSV_LINK_PARENT_BINDING)
            return ZCONTRACT_INVALID_ARG;
        if (!zscene_node_exists(world->scene, world->links[i].node))
            return ZCONTRACT_STALE_HANDLE;
    }
    for (size_t i = 0; i < world->collider_count; i++) {
        const struct zsv_collider *c = &world->colliders[i];
        if (!zscene_node_exists(world->scene, c->node))
            return ZCONTRACT_STALE_HANDLE;
        if ((c->flags & ~(ZSV_COLLIDER_STATIC_SOLID |
                          ZSV_COLLIDER_GROUNDED_PROP)) ||
            ((c->flags & ZSV_COLLIDER_GROUNDED_PROP) &&
             !(c->flags & ZSV_COLLIDER_STATIC_SOLID)) || !zsv_aabb_ok(c->bounds))
            return ZCONTRACT_INVALID_ARG;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zsv_inputs_ok(const struct zsv_world *world)
{
    enum zcontract_err err = zsv_roster_ok(world);
    if (err != ZCONTRACT_OK)
        return err;
    err = zsv_graph_ok(world->assets);
    if (err != ZCONTRACT_OK)
        return err;
    return zsv_tables_ok(world);
}

static bool zsv_arguments_ok(const struct zsv_world *world,
                             const struct zsv_config *config,
                             const struct zsv_issue *issues,
                             size_t issue_capacity,
                             const struct zsv_report *report)
{
    return world && config && report && world->scene && world->assets &&
           (issues || !issue_capacity) && (!world->node_count || world->nodes) &&
           (!world->asset_ref_count || world->asset_refs) &&
           (!world->link_count || world->links) &&
           (!world->collider_count || world->colliders);
}

static enum zcontract_err zsv_fail(enum zcontract_err err,
                                   struct zsv_report *report)
{
    *report = (struct zsv_report){0};
    return err;
}

enum zcontract_err zsv_validate(const struct zsv_world *world,
                                const struct zsv_config *config,
                                struct zsv_issue *issues,
                                size_t issue_capacity,
                                struct zsv_report *report)
{
    if (!zsv_arguments_ok(world, config, issues, issue_capacity, report))
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zsv_output_alias_ok(world, config, issues,
                                                  issue_capacity, report);
    if (err != ZCONTRACT_OK)
        return err;
    if (err == ZCONTRACT_OK && !zsv_config_ok(config))
        err = ZCONTRACT_INVALID_ARG;
    if (err == ZCONTRACT_OK)
        err = zsv_inputs_ok(world);
    if (err != ZCONTRACT_OK)
        return zsv_fail(err, report);
    struct zsv_sink sink = {.issues = issues, .capacity = issue_capacity};
    err = zsv_validate_nodes(world, config, &sink);
    if (err != ZCONTRACT_OK)
        return zsv_fail(err, report);
    zsv_validate_relations(world, config, &sink);
    zsv_validate_spatial(world, config, &sink);
    uint64_t total = sink.errors + sink.warnings;
    *report = (struct zsv_report){
        .total_issues = total,
        .total_errors = sink.errors,
        .total_warnings = sink.warnings,
        .returned_issues = sink.count,
        .truncated = total > sink.count,
        .valid = sink.errors == 0
    };
    return ZCONTRACT_OK;
}
