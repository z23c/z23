/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static bool whole_kind(enum zed_op_kind kind)
{
    return kind == ZED_OP_ADD_ENTITY || kind == ZED_OP_REMOVE_ENTITY;
}

static const struct zed_op *find_op(const struct zed_diff *diff, uint64_t id,
                                    enum zed_op_kind kind)
{
    for (size_t i = 0; i < diff->returned_ops; ++i) {
        const struct zed_op *op = &diff->ops[i];
        if (op->entity_id == id && op->kind == kind)
            return op;
    }
    return NULL;
}

static const struct zed_entity *final_entity(const struct zed_world *before,
                                             const struct zed_diff *diff,
                                             uint64_t id)
{
    const struct zed_op *add = find_op(diff, id, ZED_OP_ADD_ENTITY);
    if (add)
        return &add->entity;
    if (find_op(diff, id, ZED_OP_REMOVE_ENTITY))
        return NULL;
    return zed_find_entity(before, id);
}

static uint64_t final_parent(const struct zed_world *before,
                             const struct zed_diff *diff, uint64_t id)
{
    const struct zed_op *add = find_op(diff, id, ZED_OP_ADD_ENTITY);
    if (add)
        return add->entity.parent_id;
    const struct zed_op *move = find_op(diff, id, ZED_OP_REPARENT);
    if (move)
        return move->new_parent;
    return zed_find_entity(before, id)->parent_id;
}

static enum zcontract_err check_exclusive(const struct zed_diff *diff)
{
    for (size_t i = 0; i < diff->returned_ops; ++i) {
        const struct zed_op *a = &diff->ops[i];
        for (size_t j = i + 1; j < diff->returned_ops; ++j) {
            const struct zed_op *b = &diff->ops[j];
            if (a->entity_id != b->entity_id)
                break;
            bool whole_conflict = (whole_kind(a->kind) || whole_kind(b->kind)) &&
                a->kind != b->kind;
            bool prop_conflict = a->kind >= ZED_OP_SET_PROP &&
                b->kind >= ZED_OP_SET_PROP &&
                strcmp(a->prop_key, b->prop_key) == 0;
            if (whole_conflict || prop_conflict)
                return ZCONTRACT_CORRUPT;
        }
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err check_prop(const struct zed_entity *target,
                                     const struct zed_op *op)
{
    const struct zed_property *old = zed_find_prop(target, op->prop_key);
    if (op->kind == ZED_OP_REMOVE_PROP)
        return old && zed_property_equal(old, &op->old_prop) ?
            ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
    if (op->old_prop_present) {
        if (!old || !zed_property_equal(old, &op->old_prop))
            return ZCONTRACT_OUT_OF_RANGE;
        return ZCONTRACT_OK;
    }
    if (old)
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static enum zcontract_err check_precondition(const struct zed_world *before,
                                             const struct zed_op *op)
{
    const struct zed_entity *target = zed_find_entity(before, op->entity_id);
    if (op->kind == ZED_OP_ADD_ENTITY)
        return target ? ZCONTRACT_OUT_OF_RANGE : ZCONTRACT_OK;
    if (!target)
        return ZCONTRACT_OUT_OF_RANGE;
    switch (op->kind) {
    case ZED_OP_REMOVE_ENTITY:
        return zed_entity_equal(target, &op->entity) ?
            ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
    case ZED_OP_REPARENT:
        return target->parent_id == op->old_parent ?
            ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
    case ZED_OP_TRANSFORM:
        return zed_transform_equal(&target->trs, &op->old_trs) ?
            ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
    case ZED_OP_SET_MATERIAL:
        return target->material_id == op->old_material ?
            ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
    case ZED_OP_SET_PROP:
    case ZED_OP_REMOVE_PROP:
        return check_prop(target, op);
    default:
        return ZCONTRACT_CORRUPT;
    }
}

static enum zcontract_err check_prop_capacity(const struct zed_world *before,
                                              const struct zed_diff *diff)
{
    for (size_t i = 0; i < before->entity_count; ++i) {
        const struct zed_entity *e = &before->entities[i];
        int64_t net = (int64_t)e->prop_count;
        for (size_t j = 0; j < diff->returned_ops; ++j) {
            const struct zed_op *op = &diff->ops[j];
            if (op->entity_id != e->id)
                continue;
            if (op->kind == ZED_OP_REMOVE_PROP)
                --net;
            else if (op->kind == ZED_OP_SET_PROP && !op->old_prop_present)
                ++net;
        }
        if (net < 0 || net > (int64_t)ZED_PROPS_PER_ENTITY)
            return ZCONTRACT_CAPACITY;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err check_preconditions(const struct zed_world *before,
                                              const struct zed_diff *diff)
{
    for (size_t i = 0; i < diff->returned_ops; ++i) {
        enum zcontract_err err = check_precondition(before, &diff->ops[i]);
        if (err != ZCONTRACT_OK)
            return err;
    }
    return check_prop_capacity(before, diff);
}

static enum zcontract_err final_count(const struct zed_world *before,
                                      const struct zed_diff *diff,
                                      size_t *count)
{
    *count = before->entity_count;
    for (size_t i = 0; i < diff->returned_ops; ++i) {
        if (diff->ops[i].kind == ZED_OP_ADD_ENTITY) {
            if (*count == SIZE_MAX)
                return ZCONTRACT_OVERFLOW;
            ++*count;
        } else if (diff->ops[i].kind == ZED_OP_REMOVE_ENTITY) {
            if (!*count)
                return ZCONTRACT_CORRUPT;
            --*count;
        }
    }
    return ZCONTRACT_OK;
}

static bool parent_chain_valid(const struct zed_world *before,
                               const struct zed_diff *diff, uint64_t id,
                               size_t count)
{
    uint64_t parent = final_parent(before, diff, id);
    for (size_t depth = 0; parent; ++depth) {
        if (depth >= count || parent == id || !final_entity(before, diff, parent))
            return false;
        parent = final_parent(before, diff, parent);
    }
    return true;
}

static bool final_hierarchy_valid(const struct zed_world *before,
                                  const struct zed_diff *diff, size_t count)
{
    for (size_t i = 0; i < before->entity_count; ++i) {
        uint64_t id = before->entities[i].id;
        if (final_entity(before, diff, id) &&
            !parent_chain_valid(before, diff, id, count))
            return false;
    }
    for (size_t i = 0; i < diff->returned_ops; ++i) {
        const struct zed_op *op = &diff->ops[i];
        if (op->kind == ZED_OP_ADD_ENTITY &&
            !parent_chain_valid(before, diff, op->entity_id, count))
            return false;
    }
    return true;
}

static bool output_struct_alias(const struct zed_world *before,
                                const struct zed_diff *diff,
                                const struct zed_world *out)
{
    return zed_alias(out, sizeof *out, before, sizeof *before) ||
        zed_alias(out, sizeof *out, diff, sizeof *diff) ||
        zed_alias(out, sizeof *out, out->entities,
                  out->entity_capacity * sizeof *out->entities);
}

static bool output_storage_alias(const struct zed_world *before,
                                 const struct zed_diff *diff,
                                 const struct zed_world *out)
{
    size_t bytes = out->entity_capacity * sizeof *out->entities;
    return zed_alias(out->entities, bytes, before->entities,
                     before->entity_count * sizeof *before->entities) ||
        zed_alias(out->entities, bytes, diff->ops,
                  diff->op_capacity * sizeof *diff->ops) ||
        zed_alias(out->entities, bytes, before, sizeof *before) ||
        zed_alias(out->entities, bytes, diff, sizeof *diff);
}

static enum zcontract_err validate_output(const struct zed_world *before,
                                          const struct zed_diff *diff,
                                          const struct zed_world *out,
                                          size_t count)
{
    if (!out || (out->entity_capacity && !out->entities))
        return ZCONTRACT_INVALID_ARG;
    if (out->entity_capacity > SIZE_MAX / sizeof *out->entities)
        return ZCONTRACT_OVERFLOW;
    if (out->entity_capacity < count)
        return ZCONTRACT_CAPACITY;
    return output_struct_alias(before, diff, out) ||
        output_storage_alias(before, diff, out) ?
        ZCONTRACT_INVALID_ARG : ZCONTRACT_OK;
}

static void apply_one(struct zed_entity *entity, const struct zed_op *op)
{
    switch (op->kind) {
    case ZED_OP_REPARENT:
        entity->parent_id = op->new_parent;
        break;
    case ZED_OP_TRANSFORM:
        entity->trs = op->new_trs;
        break;
    case ZED_OP_SET_MATERIAL:
        entity->material_id = op->new_material;
        break;
    case ZED_OP_SET_PROP: {
        struct zed_property *p = zed_find_prop_mut(entity, op->prop_key);
        if (!p)
            p = &entity->props[entity->prop_count++];
        *p = op->new_prop;
        break;
    }
    case ZED_OP_REMOVE_PROP: {
        uint32_t index = (uint32_t)(zed_find_prop_mut(entity, op->prop_key) -
                                    entity->props);
        memmove(&entity->props[index], &entity->props[index + 1],
                (entity->prop_count - index - 1u) * sizeof *entity->props);
        --entity->prop_count;
        memset(&entity->props[entity->prop_count], 0, sizeof *entity->props);
        break;
    }
    default:
        break;
    }
}

static void copy_existing(const struct zed_world *before,
                          const struct zed_diff *diff, struct zed_world *out,
                          size_t *count)
{
    for (size_t i = 0; i < before->entity_count; ++i) {
        uint64_t id = before->entities[i].id;
        if (find_op(diff, id, ZED_OP_REMOVE_ENTITY))
            continue;
        struct zed_entity *entity = &out->entities[(*count)++];
        *entity = before->entities[i];
        for (size_t j = 0; j < diff->returned_ops; ++j) {
            if (diff->ops[j].entity_id == id &&
                diff->ops[j].kind == ZED_OP_REMOVE_PROP)
                apply_one(entity, &diff->ops[j]);
        }
        for (size_t j = 0; j < diff->returned_ops; ++j) {
            if (diff->ops[j].entity_id == id && !whole_kind(diff->ops[j].kind) &&
                diff->ops[j].kind != ZED_OP_REMOVE_PROP)
                apply_one(entity, &diff->ops[j]);
        }
        zed_sort_props(entity);
    }
}

static void copy_added(const struct zed_diff *diff, struct zed_world *out,
                       size_t *count)
{
    for (size_t i = 0; i < diff->returned_ops; ++i) {
        if (diff->ops[i].kind != ZED_OP_ADD_ENTITY)
            continue;
        out->entities[*count] = diff->ops[i].entity;
        zed_sort_props(&out->entities[*count]);
        ++*count;
    }
}

static void sort_entities(struct zed_entity *entities, size_t count)
{
    for (size_t i = 1; i < count; ++i) {
        struct zed_entity value = entities[i];
        size_t j = i;
        while (j && entities[j - 1].id > value.id) {
            entities[j] = entities[j - 1];
            --j;
        }
        entities[j] = value;
    }
}

enum zcontract_err zed_apply_diff(const struct zed_world *before,
                                  const struct zed_diff *diff,
                                  struct zed_world *out_world)
{
    enum zcontract_err err = zed_world_valid(before);
    if (err == ZCONTRACT_OK)
        err = zed_diff_valid(diff, true);
    if (err == ZCONTRACT_OK)
        err = check_exclusive(diff);
    if (err == ZCONTRACT_OK)
        err = check_preconditions(before, diff);
    size_t count = 0;
    if (err == ZCONTRACT_OK)
        err = final_count(before, diff, &count);
    if (err == ZCONTRACT_OK)
        err = validate_output(before, diff, out_world, count);
    if (err != ZCONTRACT_OK)
        return err;
    if (!final_hierarchy_valid(before, diff, count))
        return ZCONTRACT_OUT_OF_RANGE;
    size_t written = 0;
    copy_existing(before, diff, out_world, &written);
    copy_added(diff, out_world, &written);
    sort_entities(out_world->entities, written);
    out_world->entity_count = written;
    return ZCONTRACT_OK;
}
