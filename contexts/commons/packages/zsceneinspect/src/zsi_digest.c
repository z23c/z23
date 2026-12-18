/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsi_internal.h"

static void zsi_d_bytes(struct zcontract_digest *digest, const void *bytes, size_t size)
{
    (void)zcontract_digest_update(digest, bytes, size);
}

static void zsi_d_u8(struct zcontract_digest *digest, uint8_t value)
{
    zsi_d_bytes(digest, &value, 1u);
}

static void zsi_d_le(struct zcontract_digest *digest, uint64_t value, size_t width)
{
    unsigned char bytes[8];
    for (size_t i = 0; i < width; ++i)
        bytes[i] = (unsigned char)(value >> (i * 8u));
    zsi_d_bytes(digest, bytes, width);
}

static void zsi_d_u32(struct zcontract_digest *digest, uint32_t value)
{
    zsi_d_le(digest, value, 4u);
}

static void zsi_d_u64(struct zcontract_digest *digest, uint64_t value)
{
    zsi_d_le(digest, value, 8u);
}

static void zsi_d_float(struct zcontract_digest *digest, float value)
{
    uint32_t bits;
    memcpy(&bits, &value, sizeof bits);
    zsi_d_u32(digest, bits);
}

static void zsi_d_string(struct zcontract_digest *digest, const char *text)
{
    size_t length = strlen(text);
    zsi_d_u32(digest, (uint32_t)length);
    zsi_d_bytes(digest, text, length);
}

static void zsi_d_trs(struct zcontract_digest *digest, const struct zsi_trs *trs)
{
    for (size_t i = 0; i < 3u; ++i)
        zsi_d_float(digest, trs->position[i]);
    for (size_t i = 0; i < 4u; ++i)
        zsi_d_float(digest, trs->rotation[i]);
    for (size_t i = 0; i < 3u; ++i)
        zsi_d_float(digest, trs->scale[i]);
}

static void zsi_d_node(struct zcontract_digest *digest,
                       const struct zsi_node_state *state)
{
    zsi_d_u8(digest, state->present ? 1u : 0u);
    if (!state->present)
        return;
    zsi_d_u64(digest, state->parent);
    zsi_d_trs(digest, &state->local);
    zsi_d_trs(digest, &state->world);
}

static void zsi_d_value(struct zcontract_digest *digest,
    enum zscene_prop_type type, const union zscene_prop_value *value)
{
    switch (type) {
    case ZSCENE_PROP_BOOL:
        zsi_d_u8(digest, value->boolean ? 1u : 0u);
        break;
    case ZSCENE_PROP_I64:
        zsi_d_u64(digest, (uint64_t)value->i64);
        break;
    case ZSCENE_PROP_F32:
        zsi_d_float(digest, value->f32);
        break;
    case ZSCENE_PROP_VEC3:
        for (size_t i = 0; i < 3u; ++i)
            zsi_d_float(digest, value->vec3[i]);
        break;
    case ZSCENE_PROP_STR:
        zsi_d_string(digest, value->str);
        break;
    default:
        break;
    }
}

static void zsi_d_property(struct zcontract_digest *digest,
                           const struct zsi_property_state *state)
{
    zsi_d_u8(digest, state->present ? 1u : 0u);
    if (!state->present)
        return;
    zsi_d_u32(digest, (uint32_t)state->type);
    zsi_d_value(digest, state->type, &state->value);
}

void zsi_digest_entry(struct zcontract_digest *digest,
                      const struct zsi_diff_entry *entry)
{
    zsi_d_u32(digest, (uint32_t)entry->kind);
    zsi_d_u64(digest, entry->node);
    zsi_d_string(digest, entry->name);
    zsi_d_node(digest, &entry->before);
    zsi_d_node(digest, &entry->after);
    zsi_d_string(digest, entry->property_name);
    zsi_d_property(digest, &entry->before_property);
    zsi_d_property(digest, &entry->after_property);
}
