/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

void zed_hash_u8(struct zcontract_digest *digest, uint8_t value)
{
    (void)zcontract_digest_update(digest, &value, 1);
}

void zed_hash_u32(struct zcontract_digest *digest, uint32_t value)
{
    unsigned char bytes[4];
    for (unsigned i = 0; i < 4; ++i)
        bytes[i] = (unsigned char)(value >> (i * 8));
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

void zed_hash_u64(struct zcontract_digest *digest, uint64_t value)
{
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (unsigned char)(value >> (i * 8));
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

void zed_hash_double(struct zcontract_digest *digest, double value)
{
    uint64_t bits;
    static_assert(sizeof bits == sizeof value);
    memcpy(&bits, &value, sizeof bits);
    zed_hash_u64(digest, bits);
}

void zed_hash_text(struct zcontract_digest *digest, const char *text)
{
    size_t len = strlen(text);
    zed_hash_u32(digest, (uint32_t)len);
    (void)zcontract_digest_update(digest, text, len);
}

static void hash_float(struct zcontract_digest *digest, float value)
{
    uint32_t bits;
    static_assert(sizeof bits == sizeof value);
    memcpy(&bits, &value, sizeof bits);
    zed_hash_u32(digest, bits);
}

static void hash_transform(struct zcontract_digest *digest,
                           const struct zed_transform *trs)
{
    for (size_t i = 0; i < 3; ++i) {
        zed_hash_double(digest, trs->position[i]);
        zed_hash_double(digest, trs->scale[i]);
    }
    for (size_t i = 0; i < 4; ++i)
        zed_hash_double(digest, trs->rotation[i]);
}

void zed_hash_property(struct zcontract_digest *digest,
                       const struct zed_property *property)
{
    zed_hash_text(digest, property->key);
    zed_hash_u8(digest, (uint8_t)property->type);
    switch (property->type) {
    case ZSCENE_PROP_BOOL:
        zed_hash_u8(digest, property->value.boolean ? 1u : 0u);
        break;
    case ZSCENE_PROP_I64:
        zed_hash_u64(digest, (uint64_t)property->value.i64);
        break;
    case ZSCENE_PROP_F32:
        hash_float(digest, property->value.f32);
        break;
    case ZSCENE_PROP_VEC3:
        for (size_t i = 0; i < 3; ++i)
            hash_float(digest, property->value.vec3[i]);
        break;
    case ZSCENE_PROP_STR:
        zed_hash_text(digest, property->value.str);
        break;
    default:
        break;
    }
}

void zed_hash_entity(struct zcontract_digest *digest,
                     const struct zed_entity *entity)
{
    zed_hash_u64(digest, entity->id);
    zed_hash_u64(digest, entity->parent_id);
    zed_hash_u32(digest, entity->kind);
    zed_hash_text(digest, entity->name);
    (void)zcontract_digest_update(digest, entity->asset_id.sha3_256,
                                  sizeof entity->asset_id.sha3_256);
    hash_transform(digest, &entity->trs);
    zed_hash_u64(digest, entity->material_id);
    for (size_t i = 0; i < 3; ++i) {
        zed_hash_double(digest, entity->bounds.min[i]);
        zed_hash_double(digest, entity->bounds.max[i]);
    }
    zed_hash_u64(digest, entity->flags);
    zed_hash_u32(digest, entity->prop_count);
    for (uint32_t i = 0; i < entity->prop_count; ++i)
        zed_hash_property(digest, &entity->props[i]);
}

void zed_hash_op(struct zcontract_digest *digest, const struct zed_op *op)
{
    zed_hash_u64(digest, op->entity_id);
    zed_hash_u8(digest, (uint8_t)op->kind);
    zed_hash_text(digest, op->prop_key);
    switch (op->kind) {
    case ZED_OP_ADD_ENTITY:
    case ZED_OP_REMOVE_ENTITY:
        zed_hash_entity(digest, &op->entity);
        break;
    case ZED_OP_REPARENT:
        zed_hash_u64(digest, op->old_parent);
        zed_hash_u64(digest, op->new_parent);
        break;
    case ZED_OP_TRANSFORM:
        hash_transform(digest, &op->old_trs);
        hash_transform(digest, &op->new_trs);
        break;
    case ZED_OP_SET_MATERIAL:
        zed_hash_u64(digest, op->old_material);
        zed_hash_u64(digest, op->new_material);
        break;
    case ZED_OP_SET_PROP:
        zed_hash_u8(digest, op->old_prop_present ? 1u : 0u);
        if (op->old_prop_present)
            zed_hash_property(digest, &op->old_prop);
        zed_hash_property(digest, &op->new_prop);
        break;
    case ZED_OP_REMOVE_PROP:
        zed_hash_property(digest, &op->old_prop);
        break;
    default:
        break;
    }
}

uint64_t zed_ops_digest(const struct zed_op *ops, size_t count)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (size_t i = 0; i < count; ++i)
        zed_hash_op(&digest, &ops[i]);
    return zcontract_digest_finish(&digest);
}
