/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsv_internal.h"

static bool zsv_solid(const struct zsv_collider *collider)
{
    return (collider->flags & ZSV_COLLIDER_STATIC_SOLID) != 0;
}

static void zsv_overlap_pairs(const struct zsv_world *world,
                              const struct zsv_config *config,
                              struct zsv_sink *sink)
{
    for (size_t i = 0; i < world->collider_count; i++) {
        const struct zsv_collider *a = &world->colliders[i];
        if (!zsv_solid(a))
            continue;
        for (size_t j = i + 1; j < world->collider_count; j++) {
            const struct zsv_collider *b = &world->colliders[j];
            if (!zsv_solid(b))
                continue;
            struct zcol_contact contact;
            if (!zcol_aabb_test(a->bounds, b->bounds, &contact) ||
                !contact.hit || contact.depth <= config->max_penetration)
                continue;
            zscene_node_t primary = a->node < b->node ? a->node : b->node;
            zscene_node_t secondary = a->node < b->node ? b->node : a->node;
            zsv_emit(sink, ZSV_SOLID_OVERLAP_ANOMALY, primary, secondary,
                     contact.depth);
        }
    }
}

static bool zsv_xz_overlap(const struct zcol_aabb *a,
                           const struct zcol_aabb *b)
{
    double x = (double)(a->max.x < b->max.x ? a->max.x : b->max.x) -
               (double)(a->min.x > b->min.x ? a->min.x : b->min.x);
    double z = (double)(a->max.z < b->max.z ? a->max.z : b->max.z) -
               (double)(a->min.z > b->min.z ? a->min.z : b->min.z);
    return x > 0.0 && z > 0.0;
}

static zscene_node_t zsv_support(const struct zsv_world *world, size_t prop_index,
                                 float *top_out)
{
    const struct zsv_collider *prop = &world->colliders[prop_index];
    zscene_node_t support = ZSCENE_NODE_NULL;
    float best = 0.0f;
    for (size_t i = 0; i < world->collider_count; i++) {
        const struct zsv_collider *candidate = &world->colliders[i];
        if (i == prop_index || !zsv_solid(candidate) ||
            candidate->bounds.max.y > prop->bounds.min.y ||
            !zsv_xz_overlap(&prop->bounds, &candidate->bounds))
            continue;
        float top = candidate->bounds.max.y;
        if (support == ZSCENE_NODE_NULL || top > best ||
            (top == best && candidate->node < support)) {
            best = top;
            support = candidate->node;
        }
    }
    if (support != ZSCENE_NODE_NULL)
        *top_out = best;
    return support;
}

static void zsv_floating_props(const struct zsv_world *world,
                               const struct zsv_config *config,
                               struct zsv_sink *sink)
{
    for (size_t i = 0; i < world->collider_count; i++) {
        const struct zsv_collider *prop = &world->colliders[i];
        if (!(prop->flags & ZSV_COLLIDER_GROUNDED_PROP))
            continue;
        float support_top;
        zscene_node_t support = zsv_support(world, i, &support_top);
        if (support == ZSCENE_NODE_NULL)
            continue;
        double gap = (double)prop->bounds.min.y - support_top;
        if (gap > config->floating_height)
            zsv_emit(sink, ZSV_FLOATING_PROP_WARNING, prop->node, support, gap);
    }
}

void zsv_validate_spatial(const struct zsv_world *world,
                          const struct zsv_config *config,
                          struct zsv_sink *sink)
{
    if (config->rule_mask & ZSV_MASK_SOLID_OVERLAP_ANOMALY)
        zsv_overlap_pairs(world, config, sink);
    if (config->rule_mask & ZSV_MASK_FLOATING_PROP_WARNING)
        zsv_floating_props(world, config, sink);
}
