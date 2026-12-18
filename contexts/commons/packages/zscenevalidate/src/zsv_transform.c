/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsv_internal.h"

#include <float.h>
#include <math.h>

static enum zcontract_err zsv_node_depth(const struct zscene *scene,
                                         zscene_node_t node, uint32_t *depth)
{
    uint32_t value = 0;
    zscene_node_t current = node;
    for (;;) {
        zscene_node_t parent = zscene_node_parent(scene, current);
        if (parent == ZSCENE_NODE_NULL)
            break;
        if (!zscene_node_exists(scene, parent))
            return ZCONTRACT_STALE_HANDLE;
        value++;
        if (value > zscene_node_count(scene))
            return ZCONTRACT_CORRUPT;
        current = parent;
    }
    *depth = value;
    return ZCONTRACT_OK;
}

static bool zsv_local_trs(const struct zscene *scene, zscene_node_t node,
                          struct zsv_trs *out)
{
    float pos[3], rot[4], scale[3];
    if (!zscene_node_get_local_trs(scene, node, pos, rot, scale))
        return false;
    for (size_t i = 0; i < 3; i++) {
        out->pos[i] = pos[i];
        out->scale[i] = scale[i];
    }
    for (size_t i = 0; i < 4; i++)
        out->rot[i] = rot[i];
    return true;
}

static void zsv_rotate(const double q[4], const double v[3], double out[3])
{
    double tx = 2.0 * (q[1] * v[2] - q[2] * v[1]);
    double ty = 2.0 * (q[2] * v[0] - q[0] * v[2]);
    double tz = 2.0 * (q[0] * v[1] - q[1] * v[0]);
    out[0] = v[0] + q[3] * tx + q[1] * tz - q[2] * ty;
    out[1] = v[1] + q[3] * ty + q[2] * tx - q[0] * tz;
    out[2] = v[2] + q[3] * tz + q[0] * ty - q[1] * tx;
}

static void zsv_normalize_quat(double q[4])
{
    double norm = 0.0;
    for (size_t i = 0; i < 4; i++)
        norm += q[i] * q[i];
    if (!(norm > 0.0) || !isfinite(norm))
        return;
    double inverse = 1.0 / sqrt(norm);
    for (size_t i = 0; i < 4; i++)
        q[i] *= inverse;
}

static void zsv_compose(const struct zsv_trs *parent,
                        const struct zsv_trs *local, struct zsv_trs *out)
{
    double scaled[3], rotated[3];
    for (size_t i = 0; i < 3; i++) {
        scaled[i] = parent->scale[i] * local->pos[i];
        out->scale[i] = parent->scale[i] * local->scale[i];
    }
    zsv_rotate(parent->rot, scaled, rotated);
    for (size_t i = 0; i < 3; i++)
        out->pos[i] = parent->pos[i] + rotated[i];
    const double *a = parent->rot;
    const double *b = local->rot;
    out->rot[0] = a[3] * b[0] + a[0] * b[3] + a[1] * b[2] - a[2] * b[1];
    out->rot[1] = a[3] * b[1] - a[0] * b[2] + a[1] * b[3] + a[2] * b[0];
    out->rot[2] = a[3] * b[2] + a[0] * b[1] - a[1] * b[0] + a[2] * b[3];
    out->rot[3] = a[3] * b[3] - a[0] * b[0] - a[1] * b[1] - a[2] * b[2];
    zsv_normalize_quat(out->rot);
}

static enum zcontract_err zsv_world_trs(const struct zscene *scene,
                                        zscene_node_t node,
                                        uint32_t depth, struct zsv_trs *out)
{
    bool first = true;
    for (size_t distance = (size_t)depth + 1; distance; distance--) {
        zscene_node_t ancestor = node;
        for (size_t i = 1; i < distance; i++)
            ancestor = zscene_node_parent(scene, ancestor);
        struct zsv_trs local;
        if (!zsv_local_trs(scene, ancestor, &local))
            return ZCONTRACT_STALE_HANDLE;
        if (first) {
            *out = local;
            first = false;
        } else {
            struct zsv_trs parent = *out;
            zsv_compose(&parent, &local, out);
        }
    }
    return ZCONTRACT_OK;
}

static bool zsv_number_finite(double value)
{
    return isfinite(value) && value <= FLT_MAX && value >= -FLT_MAX;
}

static bool zsv_trs_finite(const struct zsv_trs *trs)
{
    for (size_t i = 0; i < 3; i++)
        if (!zsv_number_finite(trs->pos[i]) ||
            !zsv_number_finite(trs->scale[i]))
            return false;
    for (size_t i = 0; i < 4; i++)
        if (!zsv_number_finite(trs->rot[i]))
            return false;
    return true;
}

static bool zsv_position_finite(const struct zsv_trs *trs)
{
    for (size_t i = 0; i < 3; i++)
        if (!zsv_number_finite(trs->pos[i]))
            return false;
    return true;
}

static bool zsv_scale_bad(const struct zsv_trs *trs,
                          const struct zsv_config *config, double *measured)
{
    for (size_t i = 0; i < 3; i++) {
        double scale = trs->scale[i];
        double magnitude = fabs(scale);
        if (scale < 0.0 || magnitude < config->min_abs_scale ||
            magnitude > config->max_abs_scale) {
            *measured = scale;
            return true;
        }
    }
    return false;
}

static bool zsv_quat_bad(const struct zsv_trs *trs,
                         const struct zsv_config *config, double *measured)
{
    double length = 0.0;
    for (size_t i = 0; i < 4; i++)
        length += trs->rot[i] * trs->rot[i];
    length = sqrt(length);
    if (isfinite(length) && fabs(length - 1.0) > config->quat_tolerance) {
        *measured = length;
        return true;
    }
    return false;
}

static void zsv_check_degenerate(zscene_node_t node,
                                 const struct zsv_trs *local,
                                 const struct zsv_trs *world,
                                 const struct zsv_config *config,
                                 struct zsv_sink *sink)
{
    double measured = 0.0;
    bool bad = false;
    if (zsv_trs_finite(local)) {
        bad = zsv_scale_bad(local, config, &measured) ||
              zsv_quat_bad(local, config, &measured);
    }
    if (!bad && zsv_trs_finite(world)) {
        bad = zsv_scale_bad(world, config, &measured) ||
              zsv_quat_bad(world, config, &measured);
    }
    if (bad)
        zsv_emit(sink, ZSV_DEGENERATE_SCALE_OR_QUAT, node, 0, measured);
}

static double zsv_excursion(const struct zsv_trs *world,
                            const struct zcol_aabb *bounds)
{
    const double min[3] = {bounds->min.x, bounds->min.y, bounds->min.z};
    const double max[3] = {bounds->max.x, bounds->max.y, bounds->max.z};
    double excursion = 0.0;
    for (size_t i = 0; i < 3; i++) {
        double amount = 0.0;
        if (world->pos[i] < min[i])
            amount = min[i] - world->pos[i];
        if (world->pos[i] > max[i])
            amount = world->pos[i] - max[i];
        if (amount > excursion)
            excursion = amount;
    }
    return excursion;
}

static enum zcontract_err zsv_depths_ok(const struct zsv_world *world)
{
    for (size_t i = 0; i < world->node_count; i++) {
        uint32_t depth;
        enum zcontract_err err = zsv_node_depth(world->scene, world->nodes[i],
                                                &depth);
        if (err != ZCONTRACT_OK)
            return err;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zsv_validate_nodes(const struct zsv_world *world,
                                      const struct zsv_config *config,
                                      struct zsv_sink *sink)
{
    enum zcontract_err err = zsv_depths_ok(world);
    if (err != ZCONTRACT_OK)
        return err;
    for (size_t i = 0; i < world->node_count; i++) {
        zscene_node_t node = world->nodes[i];
        uint32_t depth = 0;
        (void)zsv_node_depth(world->scene, node, &depth);
        struct zsv_trs local, world_trs;
        if (!zsv_local_trs(world->scene, node, &local))
            return ZCONTRACT_STALE_HANDLE;
        err = zsv_world_trs(world->scene, node, depth, &world_trs);
        if (err != ZCONTRACT_OK)
            return err;
        if ((config->rule_mask & ZSV_MASK_NON_FINITE_TRANSFORM) &&
            (!zsv_trs_finite(&local) || !zsv_trs_finite(&world_trs)))
            zsv_emit(sink, ZSV_NON_FINITE_TRANSFORM, node, 0, NAN);
        if (config->rule_mask & ZSV_MASK_DEGENERATE_SCALE_OR_QUAT)
            zsv_check_degenerate(node, &local, &world_trs, config, sink);
        if ((config->rule_mask & ZSV_MASK_EXCESSIVE_DEPTH) &&
            depth > config->max_depth)
            zsv_emit(sink, ZSV_EXCESSIVE_DEPTH, node, 0, depth);
        double excursion = zsv_excursion(&world_trs, &config->world_bounds);
        if ((config->rule_mask & ZSV_MASK_OUT_OF_WORLD_BOUNDS) &&
            zsv_position_finite(&world_trs) && excursion > 0.0)
            zsv_emit(sink, ZSV_OUT_OF_WORLD_BOUNDS, node, 0, excursion);
    }
    return ZCONTRACT_OK;
}
