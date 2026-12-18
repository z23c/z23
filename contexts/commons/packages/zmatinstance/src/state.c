/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "state.h"

#include <float.h>
#include <stdbit.h>
#include <string.h>

static_assert(sizeof(float) == sizeof(uint32_t) && FLT_RADIX == 2 &&
              FLT_MANT_DIG == 24 && FLT_MAX_EXP == 128, "binary32 required");

struct field {
    size_t offset;
    unsigned channels;
};

#define PBR_FIELD(name, count) {offsetof(zmi_resolved, pbr) + offsetof(zmat_pbr, name), count}
#define TEX_FIELD(name) {offsetof(zmi_resolved, name), 0}

static const struct field fields[] = {
    PBR_FIELD(base_color, 4), PBR_FIELD(emissive, 3), PBR_FIELD(metallic, 1),
    PBR_FIELD(roughness, 1), PBR_FIELD(reflectance, 1), PBR_FIELD(normal_scale, 1),
    PBR_FIELD(ao_strength, 1), TEX_FIELD(albedo_tex), TEX_FIELD(normal_tex),
    TEX_FIELD(orm_tex)
};

static struct field field_for(uint16_t property)
{
    return fields[stdc_trailing_zeros(property)];
}

void *zmi_field(zmi_resolved *state, uint16_t property)
{
    return (unsigned char *)state + field_for(property).offset;
}

const void *zmi_read_field(const zmi_resolved *state, uint16_t property)
{
    return (const unsigned char *)state + field_for(property).offset;
}

void zmi_copy_field(void *to, const void *from, uint16_t property)
{
    unsigned channels = field_for(property).channels;
    memcpy(to, from, channels ? channels * sizeof(float) : sizeof(uint64_t));
}

static bool field_equal(const void *a, const void *b, unsigned channels)
{
    if (!channels) return memcmp(a, b, sizeof(uint64_t)) == 0;
    float lhs[4], rhs[4];
    memcpy(lhs, a, channels * sizeof(float));
    memcpy(rhs, b, channels * sizeof(float));
    for (unsigned i = 0; i < channels; ++i)
        if (lhs[i] != rhs[i]) return false;
    return true;
}

uint16_t zmi_changed_fields(const zmi_resolved *a, const zmi_resolved *b, uint16_t mask)
{
    uint16_t changed = 0;
    for (uint16_t property = 1; property <= ZMI_ORM_TEX; property <<= 1) {
        if (!(mask & property)) continue;
        if (!field_equal(zmi_read_field(a, property), zmi_read_field(b, property),
                         field_for(property).channels))
            changed |= property;
    }
    return changed;
}

static void hash_word(struct zcontract_digest *digest, uint64_t value, unsigned width)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < width; ++i)
        bytes[i] = (uint8_t)(value >> (8 * i));
    (void)zcontract_digest_update(digest, bytes, width);
}

static void hash_field(struct zcontract_digest *digest, const void *value, unsigned channels)
{
    if (!channels) {
        uint64_t id;
        memcpy(&id, value, sizeof id);
        hash_word(digest, id, 8);
        return;
    }
    float floats[4];
    memcpy(floats, value, channels * sizeof(float));
    for (unsigned i = 0; i < channels; ++i) {
        uint32_t bits = 0;
        if (floats[i] != 0.0f) memcpy(&bits, &floats[i], sizeof bits);
        hash_word(digest, bits, 4);
    }
}

enum zcontract_err zmi_content_hash(const zmi_resolved *state, uint64_t *out)
{
    if (!state || !out) return ZCONTRACT_INVALID_ARG;
    if (!zmat_pbr_validate(&state->pbr)) return ZCONTRACT_OUT_OF_RANGE;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (uint16_t property = 1; property <= ZMI_ORM_TEX; property <<= 1)
        hash_field(&digest, zmi_read_field(state, property), field_for(property).channels);
    *out = zcontract_digest_finish(&digest);
    return ZCONTRACT_OK;
}

enum zcontract_err zmi_sort_key(const zmi_pool *pool, zcontract_handle handle, uint64_t *out)
{
    if (!out) return ZCONTRACT_INVALID_ARG;
    zmi_resolved resolved;
    enum zcontract_err err = zmi_resolve(pool, handle, &resolved);
    if (err != ZCONTRACT_OK) return err;
    return zmi_content_hash(&resolved, out);
}

enum zcontract_err zmi_collect_dirty(zmi_pool *pool, zmi_dirty_list *out)
{
    if (!pool || !out || !out->handles) return ZCONTRACT_INVALID_ARG;
    size_t count = 0;
    for (uint32_t i = 0; i < pool->instance_capacity; ++i)
        count += pool->instances[i].dirty;
    if (count > out->capacity) return ZCONTRACT_CAPACITY;
    out->count = 0;
    for (uint32_t i = 0; i < pool->instance_capacity; ++i) {
        zmi_instance *slot = &pool->instances[i];
        if (!slot->dirty) continue;
        out->handles[out->count++] = slot->handle;
        slot->dirty = false;
    }
    return ZCONTRACT_OK;
}
