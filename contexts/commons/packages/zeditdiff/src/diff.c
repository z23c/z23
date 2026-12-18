/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

struct build_context {
    const struct zed_world *before;
    const struct zed_world *after;
    const struct zed_epsilon *epsilon;
    struct zed_diff *out;
    struct zcontract_digest digest;
};

static enum zcontract_err emit_op(struct build_context *context,
                                  const struct zed_op *op)
{
    struct zed_diff *out = context->out;
    if (out->total_ops == SIZE_MAX)
        return ZCONTRACT_OVERFLOW;
    if (out->returned_ops < out->op_capacity)
        out->ops[out->returned_ops++] = *op;
    ++out->total_ops;
    zed_hash_op(&context->digest, op);
    switch (op->kind) {
    case ZED_OP_ADD_ENTITY: ++out->summary.added; break;
    case ZED_OP_REMOVE_ENTITY: ++out->summary.removed; break;
    case ZED_OP_REPARENT: ++out->summary.reparented; break;
    case ZED_OP_TRANSFORM: ++out->summary.moved; break;
    case ZED_OP_SET_MATERIAL: ++out->summary.material_changes; break;
    case ZED_OP_SET_PROP:
    case ZED_OP_REMOVE_PROP: ++out->summary.prop_changes; break;
    default: break;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err emit_whole(struct build_context *context, uint64_t id,
                                     enum zed_op_kind kind,
                                     const struct zed_entity *entity)
{
    struct zed_op op = {0};
    op.entity_id = id;
    op.kind = kind;
    op.entity = *entity;
    zed_sort_props(&op.entity);
    return emit_op(context, &op);
}

static enum zcontract_err emit_reparent(struct build_context *context,
                                        const struct zed_entity *before,
                                        const struct zed_entity *after)
{
    if (before->parent_id == after->parent_id)
        return ZCONTRACT_OK;
    struct zed_op op = {.entity_id = before->id, .kind = ZED_OP_REPARENT,
        .old_parent = before->parent_id, .new_parent = after->parent_id};
    return emit_op(context, &op);
}

static enum zcontract_err emit_transform(struct build_context *context,
                                         const struct zed_entity *before,
                                         const struct zed_entity *after)
{
    if (!zed_transform_changed(&before->trs, &after->trs, context->epsilon))
        return ZCONTRACT_OK;
    struct zed_op op = {.entity_id = before->id, .kind = ZED_OP_TRANSFORM,
        .old_trs = before->trs, .new_trs = after->trs};
    return emit_op(context, &op);
}

static enum zcontract_err emit_material(struct build_context *context,
                                        const struct zed_entity *before,
                                        const struct zed_entity *after)
{
    if (before->material_id == after->material_id)
        return ZCONTRACT_OK;
    struct zed_op op = {.entity_id = before->id, .kind = ZED_OP_SET_MATERIAL,
        .old_material = before->material_id, .new_material = after->material_id};
    return emit_op(context, &op);
}

static const struct zed_property *next_changed_prop(
    const struct zed_entity *before, const struct zed_entity *after,
    const char *previous)
{
    const struct zed_property *best = NULL;
    for (uint32_t i = 0; i < after->prop_count; ++i) {
        const struct zed_property *p = &after->props[i];
        const struct zed_property *old = zed_find_prop(before, p->key);
        bool changed = !old || !zed_property_equal(old, p);
        bool later = strcmp(p->key, previous) > 0;
        bool closer = !best || strcmp(p->key, best->key) < 0;
        if (changed && later && closer)
            best = p;
    }
    return best;
}

static enum zcontract_err emit_set_props(struct build_context *context,
                                         const struct zed_entity *before,
                                         const struct zed_entity *after)
{
    const char *previous = "";
    for (;;) {
        const struct zed_property *p = next_changed_prop(before, after, previous);
        if (!p)
            return ZCONTRACT_OK;
        const struct zed_property *old = zed_find_prop(before, p->key);
        struct zed_op op = {.entity_id = before->id, .kind = ZED_OP_SET_PROP,
            .old_prop_present = old != NULL};
        memcpy(op.prop_key, p->key, sizeof op.prop_key);
        op.new_prop = *p;
        if (old)
            op.old_prop = *old;
        enum zcontract_err err = emit_op(context, &op);
        if (err != ZCONTRACT_OK)
            return err;
        previous = p->key;
    }
}

static const struct zed_property *next_removed_prop(
    const struct zed_entity *before, const struct zed_entity *after,
    const char *previous)
{
    const struct zed_property *best = NULL;
    for (uint32_t i = 0; i < before->prop_count; ++i) {
        const struct zed_property *p = &before->props[i];
        bool later = strcmp(p->key, previous) > 0;
        bool closer = !best || strcmp(p->key, best->key) < 0;
        if (!zed_find_prop(after, p->key) && later && closer)
            best = p;
    }
    return best;
}

static enum zcontract_err emit_remove_props(struct build_context *context,
                                            const struct zed_entity *before,
                                            const struct zed_entity *after)
{
    const char *previous = "";
    for (;;) {
        const struct zed_property *p = next_removed_prop(before, after, previous);
        if (!p)
            return ZCONTRACT_OK;
        struct zed_op op = {.entity_id = before->id, .kind = ZED_OP_REMOVE_PROP,
            .old_prop = *p};
        memcpy(op.prop_key, p->key, sizeof op.prop_key);
        enum zcontract_err err = emit_op(context, &op);
        if (err != ZCONTRACT_OK)
            return err;
        previous = p->key;
    }
}

static enum zcontract_err emit_common(struct build_context *context,
                                      const struct zed_entity *before,
                                      const struct zed_entity *after)
{
    enum zcontract_err err = emit_reparent(context, before, after);
    if (err == ZCONTRACT_OK)
        err = emit_transform(context, before, after);
    if (err == ZCONTRACT_OK)
        err = emit_material(context, before, after);
    if (err == ZCONTRACT_OK)
        err = emit_set_props(context, before, after);
    if (err == ZCONTRACT_OK)
        err = emit_remove_props(context, before, after);
    return err;
}

static uint64_t next_id(const struct zed_world *before,
                        const struct zed_world *after, uint64_t previous)
{
    uint64_t best = 0;
    for (size_t i = 0; i < before->entity_count + after->entity_count; ++i) {
        const struct zed_world *w = i < before->entity_count ? before : after;
        size_t index = i < before->entity_count ? i : i - before->entity_count;
        uint64_t id = w->entities[index].id;
        if (id > previous && (!best || id < best))
            best = id;
    }
    return best;
}

static enum zcontract_err build_diff(struct build_context *context)
{
    zcontract_digest_init(&context->digest);
    uint64_t previous = 0;
    for (;;) {
        uint64_t id = next_id(context->before, context->after, previous);
        if (!id)
            break;
        const struct zed_entity *b = zed_find_entity(context->before, id);
        const struct zed_entity *a = zed_find_entity(context->after, id);
        enum zcontract_err err;
        if (!b)
            err = emit_whole(context, id, ZED_OP_ADD_ENTITY, a);
        else if (!a)
            err = emit_whole(context, id, ZED_OP_REMOVE_ENTITY, b);
        else
            err = emit_common(context, b, a);
        if (err != ZCONTRACT_OK)
            return err;
        previous = id;
    }
    context->out->truncated = context->out->returned_ops < context->out->total_ops;
    context->out->digest = zcontract_digest_finish(&context->digest);
    return ZCONTRACT_OK;
}

static enum zcontract_err validate_metadata(const struct zed_world *before,
                                            const struct zed_world *after)
{
    for (size_t i = 0; i < before->entity_count; ++i) {
        const struct zed_entity *a = zed_find_entity(after, before->entities[i].id);
        if (a && !zed_metadata_equal(&before->entities[i], a))
            return ZCONTRACT_UNSUPPORTED;
    }
    return ZCONTRACT_OK;
}

static bool struct_alias(const struct zed_world *before,
                         const struct zed_world *after,
                         const struct zed_epsilon *epsilon,
                         const struct zed_diff *out)
{
    return zed_alias(out, sizeof *out, before, sizeof *before) ||
        zed_alias(out, sizeof *out, after, sizeof *after) ||
        zed_alias(out, sizeof *out, epsilon, sizeof *epsilon) ||
        zed_alias(out, sizeof *out, out->ops,
                  out->op_capacity * sizeof *out->ops);
}

static bool storage_alias(const struct zed_world *before,
                          const struct zed_world *after,
                          const struct zed_epsilon *epsilon,
                          const struct zed_diff *out)
{
    size_t ops_bytes = out->op_capacity * sizeof *out->ops;
    size_t before_bytes = before->entity_count * sizeof *before->entities;
    size_t after_bytes = after->entity_count * sizeof *after->entities;
    return zed_alias(out->ops, ops_bytes, before->entities, before_bytes) ||
        zed_alias(out->ops, ops_bytes, after->entities, after_bytes) ||
        zed_alias(out->ops, ops_bytes, epsilon, sizeof *epsilon) ||
        zed_alias(out, sizeof *out, before->entities, before_bytes) ||
        zed_alias(out, sizeof *out, after->entities, after_bytes);
}

static enum zcontract_err validate_call(const struct zed_world *before,
                                        const struct zed_world *after,
                                        const struct zed_epsilon *epsilon,
                                        const struct zed_diff *out)
{
    if (!out || (out->op_capacity && !out->ops))
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zed_world_valid(before);
    if (err == ZCONTRACT_OK)
        err = zed_world_valid(after);
    if (err == ZCONTRACT_OK)
        err = zed_epsilon_valid(epsilon);
    if (err != ZCONTRACT_OK)
        return err;
    if (out->op_capacity > SIZE_MAX / sizeof *out->ops)
        return ZCONTRACT_OVERFLOW;
    err = validate_metadata(before, after);
    if (err != ZCONTRACT_OK)
        return err;
    return struct_alias(before, after, epsilon, out) ||
        storage_alias(before, after, epsilon, out) ?
        ZCONTRACT_INVALID_ARG : ZCONTRACT_OK;
}

enum zcontract_err zed_compute_diff(const struct zed_world *before,
                                    const struct zed_world *after,
                                    const struct zed_epsilon *epsilon,
                                    struct zed_diff *out)
{
    enum zcontract_err err = validate_call(before, after, epsilon, out);
    if (err != ZCONTRACT_OK)
        return err;
    struct zed_diff plan = {0};
    struct build_context dry = {
        .before = before, .after = after, .epsilon = epsilon, .out = &plan
    };
    err = build_diff(&dry);
    if (err != ZCONTRACT_OK)
        return err;
    struct zed_diff result = {.ops = out->ops, .op_capacity = out->op_capacity};
    struct build_context build = {
        .before = before, .after = after, .epsilon = epsilon, .out = &result
    };
    (void)build_diff(&build);
    *out = result;
    return ZCONTRACT_OK;
}
