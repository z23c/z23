/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

bool zed_alias(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    if (!a_bytes || !b_bytes)
        return false;
    if (!a || !b)
        return true;
    uintptr_t ap = (uintptr_t)a;
    uintptr_t bp = (uintptr_t)b;
    if (ap > UINTPTR_MAX - a_bytes || bp > UINTPTR_MAX - b_bytes)
        return true;
    return ap < bp + b_bytes && bp < ap + a_bytes;
}

static bool utf8_step(const unsigned char *s, size_t left, size_t *width)
{
    uint32_t cp;
    uint32_t minimum;
    if (s[0] < 0x80u) {
        *width = 1;
        return true;
    }
    if (s[0] >= 0xc2u && s[0] <= 0xdfu) {
        *width = 2;
        cp = s[0] & 0x1fu;
        minimum = 0x80u;
    } else if (s[0] >= 0xe0u && s[0] <= 0xefu) {
        *width = 3;
        cp = s[0] & 0x0fu;
        minimum = 0x800u;
    } else if (s[0] >= 0xf0u && s[0] <= 0xf4u) {
        *width = 4;
        cp = s[0] & 0x07u;
        minimum = 0x10000u;
    } else {
        return false;
    }
    if (left < *width)
        return false;
    for (size_t i = 1; i < *width; ++i) {
        if ((s[i] & 0xc0u) != 0x80u)
            return false;
        cp = (cp << 6) | (s[i] & 0x3fu);
    }
    return cp >= minimum && cp <= 0x10ffffu &&
        (cp < 0xd800u || cp > 0xdfffu);
}

bool zed_text_valid(const char *text, size_t capacity, bool allow_empty)
{
    if (!text || !capacity)
        return false;
    const char *nul = memchr(text, '\0', capacity);
    if (!nul || (!allow_empty && nul == text))
        return false;
    const unsigned char *p = (const unsigned char *)text;
    size_t left = (size_t)(nul - text);
    while (left) {
        size_t width = 0;
        if (!utf8_step(p, left, &width))
            return false;
        p += width;
        left -= width;
    }
    return true;
}

static bool transform_valid(const struct zed_transform *trs)
{
    for (size_t i = 0; i < 3; ++i) {
        if (!isfinite(trs->position[i]) || !isfinite(trs->scale[i]))
            return false;
    }
    for (size_t i = 0; i < 4; ++i) {
        if (!isfinite(trs->rotation[i]))
            return false;
    }
    return true;
}

static bool value_valid(enum zscene_prop_type type,
                        const union zscene_prop_value *value)
{
    switch (type) {
    case ZSCENE_PROP_BOOL:
    case ZSCENE_PROP_I64:
        return true;
    case ZSCENE_PROP_F32:
        return isfinite(value->f32);
    case ZSCENE_PROP_VEC3:
        return isfinite(value->vec3[0]) && isfinite(value->vec3[1]) &&
            isfinite(value->vec3[2]);
    case ZSCENE_PROP_STR:
        return zed_text_valid(value->str, sizeof value->str, true);
    default:
        return false;
    }
}

static bool bounds_valid(const struct zed_bounds *bounds)
{
    for (size_t i = 0; i < 3; ++i) {
        if (!isfinite(bounds->min[i]) || !isfinite(bounds->max[i]))
            return false;
    }
    return true;
}

enum zcontract_err zed_entity_valid(const struct zed_entity *entity)
{
    if (!entity)
        return ZCONTRACT_INVALID_ARG;
    if (!entity->id || entity->prop_count > ZED_PROPS_PER_ENTITY)
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zed_text_valid(entity->name, sizeof entity->name, true) ||
        !transform_valid(&entity->trs) || !bounds_valid(&entity->bounds))
        return ZCONTRACT_INVALID_ARG;
    for (uint32_t i = 0; i < entity->prop_count; ++i) {
        const struct zed_property *p = &entity->props[i];
        if (!zed_text_valid(p->key, sizeof p->key, false) ||
            !value_valid(p->type, &p->value))
            return ZCONTRACT_INVALID_ARG;
        for (uint32_t j = 0; j < i; ++j) {
            if (strcmp(p->key, entity->props[j].key) == 0)
                return ZCONTRACT_OUT_OF_RANGE;
        }
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err parents_valid(const struct zed_world *world);

enum zcontract_err zed_world_valid(const struct zed_world *world)
{
    if (!world || (world->entity_capacity && !world->entities))
        return ZCONTRACT_INVALID_ARG;
    if (world->entity_count > world->entity_capacity)
        return ZCONTRACT_OUT_OF_RANGE;
    if (world->entity_capacity > SIZE_MAX / sizeof *world->entities)
        return ZCONTRACT_OVERFLOW;
    for (size_t i = 0; i < world->entity_count; ++i) {
        enum zcontract_err err = zed_entity_valid(&world->entities[i]);
        if (err != ZCONTRACT_OK)
            return err;
        for (size_t j = 0; j < i; ++j) {
            if (world->entities[i].id == world->entities[j].id)
                return ZCONTRACT_OUT_OF_RANGE;
        }
    }
    return parents_valid(world);
}

static enum zcontract_err parents_valid(const struct zed_world *world)
{
    for (size_t i = 0; i < world->entity_count; ++i) {
        uint64_t id = world->entities[i].id;
        uint64_t parent = world->entities[i].parent_id;
        for (size_t depth = 0; parent; ++depth) {
            const struct zed_entity *p = zed_find_entity(world, parent);
            if (!p || p->id == id || depth >= world->entity_count)
                return ZCONTRACT_OUT_OF_RANGE;
            parent = p->parent_id;
        }
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zed_epsilon_valid(const struct zed_epsilon *epsilon)
{
    if (!epsilon)
        return ZCONTRACT_INVALID_ARG;
    if (!isfinite(epsilon->pos_eps) || !isfinite(epsilon->rot_eps) ||
        !isfinite(epsilon->scale_eps))
        return ZCONTRACT_INVALID_ARG;
    if (epsilon->pos_eps < 0.0 || epsilon->rot_eps < 0.0 ||
        epsilon->scale_eps < 0.0)
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static enum zcontract_err prop_op_valid(const struct zed_op *op)
{
    if (!zed_text_valid(op->prop_key, sizeof op->prop_key, false))
        return ZCONTRACT_CORRUPT;
    const struct zed_property *p = op->kind == ZED_OP_SET_PROP ?
        &op->new_prop : &op->old_prop;
    if (strcmp(op->prop_key, p->key) != 0 ||
        !zed_text_valid(p->key, sizeof p->key, false) ||
        !value_valid(p->type, &p->value))
        return ZCONTRACT_CORRUPT;
    if (op->kind == ZED_OP_SET_PROP && op->old_prop_present) {
        p = &op->old_prop;
        if (strcmp(op->prop_key, p->key) != 0 ||
            !value_valid(p->type, &p->value))
            return ZCONTRACT_CORRUPT;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err nonprop_op_valid(const struct zed_op *op)
{
    if (op->prop_key[0] != '\0')
        return ZCONTRACT_CORRUPT;
    if (op->kind == ZED_OP_ADD_ENTITY || op->kind == ZED_OP_REMOVE_ENTITY)
        return op->entity.id == op->entity_id ?
            zed_entity_valid(&op->entity) : ZCONTRACT_CORRUPT;
    if (op->kind == ZED_OP_TRANSFORM)
        return transform_valid(&op->old_trs) && transform_valid(&op->new_trs) ?
            ZCONTRACT_OK : ZCONTRACT_CORRUPT;
    return ZCONTRACT_OK;
}

enum zcontract_err zed_op_valid(const struct zed_op *op)
{
    if (!op)
        return ZCONTRACT_INVALID_ARG;
    if (!op->entity_id || op->kind < ZED_OP_ADD_ENTITY ||
        op->kind > ZED_OP_REMOVE_PROP)
        return ZCONTRACT_CORRUPT;
    if (op->kind == ZED_OP_SET_PROP || op->kind == ZED_OP_REMOVE_PROP)
        return prop_op_valid(op);
    return nonprop_op_valid(op);
}

static bool summary_equal(const struct zed_diff *diff)
{
    struct zed_diff_summary s = {0};
    for (size_t i = 0; i < diff->returned_ops; ++i) {
        const struct zed_op *op = &diff->ops[i];
        s.added += op->kind == ZED_OP_ADD_ENTITY;
        s.removed += op->kind == ZED_OP_REMOVE_ENTITY;
        s.moved += op->kind == ZED_OP_TRANSFORM;
        s.reparented += op->kind == ZED_OP_REPARENT;
        s.material_changes += op->kind == ZED_OP_SET_MATERIAL;
        s.prop_changes += op->kind == ZED_OP_SET_PROP ||
            op->kind == ZED_OP_REMOVE_PROP;
    }
    return s.added == diff->summary.added &&
        s.removed == diff->summary.removed && s.moved == diff->summary.moved &&
        s.reparented == diff->summary.reparented &&
        s.material_changes == diff->summary.material_changes &&
        s.prop_changes == diff->summary.prop_changes;
}

static enum zcontract_err diff_shape_valid(const struct zed_diff *diff,
                                           bool require_complete)
{
    if (!diff || (diff->op_capacity && !diff->ops))
        return ZCONTRACT_INVALID_ARG;
    if (diff->op_capacity > SIZE_MAX / sizeof *diff->ops)
        return ZCONTRACT_OVERFLOW;
    if (diff->returned_ops > diff->op_capacity ||
        diff->returned_ops > diff->total_ops ||
        diff->truncated != (diff->returned_ops < diff->total_ops))
        return ZCONTRACT_CORRUPT;
    return require_complete && diff->truncated ?
        ZCONTRACT_CAPACITY : ZCONTRACT_OK;
}

static enum zcontract_err diff_contents_valid(const struct zed_diff *diff)
{
    for (size_t i = 0; i < diff->returned_ops; ++i) {
        enum zcontract_err err = zed_op_valid(&diff->ops[i]);
        if (err != ZCONTRACT_OK)
            return err;
        if (i && zed_op_order(&diff->ops[i - 1], &diff->ops[i]) >= 0)
            return ZCONTRACT_CORRUPT;
    }
    if (!diff->truncated &&
        (!summary_equal(diff) || diff->digest != zed_ops_digest(diff->ops,
                                                                diff->returned_ops)))
        return ZCONTRACT_CORRUPT;
    return ZCONTRACT_OK;
}

enum zcontract_err zed_diff_valid(const struct zed_diff *diff,
                                  bool require_complete)
{
    enum zcontract_err err = diff_shape_valid(diff, require_complete);
    return err == ZCONTRACT_OK ? diff_contents_valid(diff) : err;
}
