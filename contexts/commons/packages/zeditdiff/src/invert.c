/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static struct zed_op invert_one(const struct zed_op *source)
{
    struct zed_op out = {
        .entity_id = source->entity_id,
        .kind = source->kind,
        .entity = source->entity,
        .old_parent = source->new_parent,
        .new_parent = source->old_parent,
        .old_trs = source->new_trs,
        .new_trs = source->old_trs,
        .old_material = source->new_material,
        .new_material = source->old_material
    };
    memcpy(out.prop_key, source->prop_key, sizeof out.prop_key);
    switch (source->kind) {
    case ZED_OP_ADD_ENTITY:
        out.kind = ZED_OP_REMOVE_ENTITY;
        break;
    case ZED_OP_REMOVE_ENTITY:
        out.kind = ZED_OP_ADD_ENTITY;
        break;
    case ZED_OP_SET_PROP:
        if (source->old_prop_present) {
            out.old_prop = source->new_prop;
            out.new_prop = source->old_prop;
            out.old_prop_present = true;
        } else {
            out.kind = ZED_OP_REMOVE_PROP;
            out.old_prop = source->new_prop;
        }
        break;
    case ZED_OP_REMOVE_PROP:
        out.kind = ZED_OP_SET_PROP;
        out.new_prop = source->old_prop;
        out.old_prop_present = false;
        break;
    default:
        break;
    }
    return out;
}

static void sort_ops(struct zed_op *ops, size_t count)
{
    for (size_t i = 1; i < count; ++i) {
        struct zed_op value = ops[i];
        size_t j = i;
        while (j && zed_op_order(&ops[j - 1], &value) > 0) {
            ops[j] = ops[j - 1];
            --j;
        }
        ops[j] = value;
    }
}

static bool invert_alias(const struct zed_diff *diff,
                         const struct zed_diff *out)
{
    size_t source_bytes = diff->op_capacity * sizeof *diff->ops;
    size_t out_bytes = out->op_capacity * sizeof *out->ops;
    return zed_alias(out, sizeof *out, diff, sizeof *diff) ||
        zed_alias(out, sizeof *out, diff->ops, source_bytes) ||
        zed_alias(out, sizeof *out, out->ops, out_bytes) ||
        zed_alias(out->ops, out_bytes, diff->ops, source_bytes) ||
        zed_alias(out->ops, out_bytes, diff, sizeof *diff);
}

static enum zcontract_err validate_output(const struct zed_diff *diff,
                                          const struct zed_diff *out)
{
    if (!out || (out->op_capacity && !out->ops))
        return ZCONTRACT_INVALID_ARG;
    if (out->op_capacity > SIZE_MAX / sizeof *out->ops)
        return ZCONTRACT_OVERFLOW;
    if (out->op_capacity < diff->returned_ops)
        return ZCONTRACT_CAPACITY;
    return invert_alias(diff, out) ? ZCONTRACT_INVALID_ARG : ZCONTRACT_OK;
}

enum zcontract_err zed_invert_diff(const struct zed_diff *diff,
                                   struct zed_diff *out)
{
    enum zcontract_err err = zed_diff_valid(diff, true);
    if (err == ZCONTRACT_OK)
        err = validate_output(diff, out);
    if (err != ZCONTRACT_OK)
        return err;
    struct zed_diff result = {
        .ops = out->ops,
        .op_capacity = out->op_capacity,
        .total_ops = diff->returned_ops,
        .returned_ops = diff->returned_ops,
        .summary = {
            .added = diff->summary.removed,
            .removed = diff->summary.added,
            .moved = diff->summary.moved,
            .reparented = diff->summary.reparented,
            .material_changes = diff->summary.material_changes,
            .prop_changes = diff->summary.prop_changes
        }
    };
    for (size_t i = 0; i < diff->returned_ops; ++i)
        result.ops[i] = invert_one(&diff->ops[i]);
    sort_ops(result.ops, result.returned_ops);
    result.digest = zed_ops_digest(result.ops, result.returned_ops);
    *out = result;
    return ZCONTRACT_OK;
}
