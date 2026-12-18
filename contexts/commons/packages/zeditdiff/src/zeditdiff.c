/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

const struct zed_entity *zed_find_entity(const struct zed_world *world,
                                         uint64_t id)
{
    for (size_t i = 0; i < world->entity_count; ++i) {
        if (world->entities[i].id == id)
            return &world->entities[i];
    }
    return NULL;
}

struct zed_entity *zed_find_entity_mut(struct zed_world *world, uint64_t id)
{
    for (size_t i = 0; i < world->entity_count; ++i) {
        if (world->entities[i].id == id)
            return &world->entities[i];
    }
    return NULL;
}

const struct zed_property *zed_find_prop(const struct zed_entity *entity,
                                         const char *key)
{
    for (uint32_t i = 0; i < entity->prop_count; ++i) {
        if (strcmp(entity->props[i].key, key) == 0)
            return &entity->props[i];
    }
    return NULL;
}

struct zed_property *zed_find_prop_mut(struct zed_entity *entity,
                                       const char *key)
{
    for (uint32_t i = 0; i < entity->prop_count; ++i) {
        if (strcmp(entity->props[i].key, key) == 0)
            return &entity->props[i];
    }
    return NULL;
}

bool zed_property_equal(const struct zed_property *a,
                        const struct zed_property *b)
{
    if (a->type != b->type || strcmp(a->key, b->key) != 0)
        return false;
    switch (a->type) {
    case ZSCENE_PROP_BOOL:
        return a->value.boolean == b->value.boolean;
    case ZSCENE_PROP_I64:
        return a->value.i64 == b->value.i64;
    case ZSCENE_PROP_F32:
        return memcmp(&a->value.f32, &b->value.f32, sizeof a->value.f32) == 0;
    case ZSCENE_PROP_VEC3:
        return memcmp(a->value.vec3, b->value.vec3,
                      sizeof a->value.vec3) == 0;
    case ZSCENE_PROP_STR:
        return strcmp(a->value.str, b->value.str) == 0;
    default:
        return false;
    }
}

bool zed_transform_equal(const struct zed_transform *a,
                         const struct zed_transform *b)
{
    return memcmp(a, b, sizeof *a) == 0;
}

static bool vector_changed(const double *a, const double *b, size_t count,
                           double epsilon)
{
    for (size_t i = 0; i < count; ++i) {
        if (fabs(a[i] - b[i]) > epsilon)
            return true;
    }
    return false;
}

bool zed_transform_changed(const struct zed_transform *before,
                           const struct zed_transform *after,
                           const struct zed_epsilon *epsilon)
{
    return vector_changed(before->position, after->position, 3,
                          epsilon->pos_eps) ||
        vector_changed(before->rotation, after->rotation, 4,
                       epsilon->rot_eps) ||
        vector_changed(before->scale, after->scale, 3, epsilon->scale_eps);
}

bool zed_metadata_equal(const struct zed_entity *a,
                        const struct zed_entity *b)
{
    return a->id == b->id && a->kind == b->kind &&
        strcmp(a->name, b->name) == 0 &&
        memcmp(&a->asset_id, &b->asset_id, sizeof a->asset_id) == 0 &&
        memcmp(&a->bounds, &b->bounds, sizeof a->bounds) == 0 &&
        a->flags == b->flags;
}

bool zed_entity_equal(const struct zed_entity *a, const struct zed_entity *b)
{
    if (!zed_metadata_equal(a, b) || a->parent_id != b->parent_id ||
        a->material_id != b->material_id ||
        !zed_transform_equal(&a->trs, &b->trs) ||
        a->prop_count != b->prop_count)
        return false;
    for (uint32_t i = 0; i < a->prop_count; ++i) {
        const struct zed_property *p = zed_find_prop(b, a->props[i].key);
        if (!p || !zed_property_equal(&a->props[i], p))
            return false;
    }
    return true;
}

void zed_sort_props(struct zed_entity *entity)
{
    for (uint32_t i = 1; i < entity->prop_count; ++i) {
        struct zed_property value = entity->props[i];
        uint32_t j = i;
        while (j && strcmp(entity->props[j - 1].key, value.key) > 0) {
            entity->props[j] = entity->props[j - 1];
            --j;
        }
        entity->props[j] = value;
    }
}

int zed_op_order(const struct zed_op *a, const struct zed_op *b)
{
    if (a->entity_id != b->entity_id)
        return a->entity_id < b->entity_id ? -1 : 1;
    if (a->kind != b->kind)
        return a->kind < b->kind ? -1 : 1;
    int order = strcmp(a->prop_key, b->prop_key);
    return order < 0 ? -1 : order > 0 ? 1 : 0;
}

const char *zed_op_name(enum zed_op_kind kind)
{
    static const char *const names[] = {
        "invalid", "add_entity", "remove_entity", "reparent", "transform",
        "set_material", "set_prop", "remove_prop"
    };
    return (unsigned)kind <= ZED_OP_REMOVE_PROP ? names[kind] : names[0];
}

static bool entity_equivalent(const struct zed_entity *a,
                              const struct zed_entity *b,
                              const struct zed_epsilon *epsilon)
{
    if (!zed_metadata_equal(a, b) || a->parent_id != b->parent_id ||
        a->material_id != b->material_id || a->prop_count != b->prop_count ||
        zed_transform_changed(&a->trs, &b->trs, epsilon))
        return false;
    for (uint32_t i = 0; i < a->prop_count; ++i) {
        const struct zed_property *p = zed_find_prop(b, a->props[i].key);
        if (!p || !zed_property_equal(&a->props[i], p))
            return false;
    }
    return true;
}

static bool world_output_aliased(const struct zed_world *a,
                                 const struct zed_world *b,
                                 const struct zed_epsilon *epsilon,
                                 const bool *out)
{
    size_t an = a->entity_count * sizeof *a->entities;
    size_t bn = b->entity_count * sizeof *b->entities;
    return zed_alias(out, sizeof *out, a, sizeof *a) ||
        zed_alias(out, sizeof *out, b, sizeof *b) ||
        zed_alias(out, sizeof *out, epsilon, sizeof *epsilon) ||
        zed_alias(out, sizeof *out, a->entities, an) ||
        zed_alias(out, sizeof *out, b->entities, bn);
}

enum zcontract_err zed_world_equal(const struct zed_world *a,
                                   const struct zed_world *b,
                                   const struct zed_epsilon *epsilon,
                                   bool *out_equal)
{
    if (!a || !b || !out_equal)
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zed_epsilon_valid(epsilon);
    if (err == ZCONTRACT_OK)
        err = zed_world_valid(a);
    if (err == ZCONTRACT_OK)
        err = zed_world_valid(b);
    if (err != ZCONTRACT_OK)
        return err;
    if (world_output_aliased(a, b, epsilon, out_equal))
        return ZCONTRACT_INVALID_ARG;
    bool equal = a->entity_count == b->entity_count;
    for (size_t i = 0; equal && i < a->entity_count; ++i) {
        const struct zed_entity *other = zed_find_entity(b, a->entities[i].id);
        equal = other && entity_equivalent(&a->entities[i], other, epsilon);
    }
    *out_equal = equal;
    return ZCONTRACT_OK;
}
