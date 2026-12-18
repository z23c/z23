/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znetsess_internal.h"

#include <math.h>
#include <string.h>

bool zns_vec_ok(struct znetsess_vec3 value)
{
    return isfinite(value.x) && isfinite(value.y) && isfinite(value.z);
}

bool zns_entity_ok(const struct znetsess_entity *entity)
{
    return entity && entity->id && entity->region_id &&
           zns_vec_ok(entity->position) && zns_vec_ok(entity->velocity);
}

bool zns_storage_size(const void *storage, size_t count, size_t stride,
                      size_t *bytes)
{
    if (!storage || !count || !stride || !bytes || count > SIZE_MAX / stride)
        return false;
    *bytes = count * stride;
    return true;
}

bool zns_overlap(const void *a, size_t a_size, const void *b, size_t b_size)
{
    uintptr_t a_start, b_start;
    if (!a_size || !b_size)
        return false;
    a_start = (uintptr_t)a;
    b_start = (uintptr_t)b;
    if (a_size - 1 > UINTPTR_MAX - a_start ||
        b_size - 1 > UINTPTR_MAX - b_start)
        return true;
    return a_start <= b_start + b_size - 1 &&
           b_start <= a_start + a_size - 1;
}

void zns_put16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)value;
    out[1] = (uint8_t)(value >> 8);
}

void zns_put32(uint8_t *out, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        out[i] = (uint8_t)(value >> (8 * i));
}

void zns_put64(uint8_t *out, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        out[i] = (uint8_t)(value >> (8 * i));
}

uint16_t zns_get16(const uint8_t *bytes)
{
    return (uint16_t)((uint16_t)bytes[0] | (uint16_t)bytes[1] << 8);
}

uint32_t zns_get32(const uint8_t *bytes)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= (uint32_t)bytes[i] << (8 * i);
    return value;
}

uint64_t zns_get64(const uint8_t *bytes)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}

void zns_put_float(uint8_t *out, float value)
{
    uint32_t bits;
    if (value == 0.0f)
        value = 0.0f;
    memcpy(&bits, &value, sizeof bits);
    zns_put32(out, bits);
}

float zns_get_float(const uint8_t *bytes)
{
    uint32_t bits = zns_get32(bytes);
    float value;
    memcpy(&value, &bits, sizeof value);
    return value;
}

uint64_t zns_hash_bytes(uint64_t hash, const uint8_t *bytes, size_t size)
{
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ bytes[i]) * UINT64_C(1099511628211);
    return hash;
}

void zns_hash_u32(uint64_t *hash, uint32_t value)
{
    uint8_t bytes[4];
    zns_put32(bytes, value);
    *hash = zns_hash_bytes(*hash, bytes, sizeof bytes);
}

void zns_hash_u64(uint64_t *hash, uint64_t value)
{
    uint8_t bytes[8];
    zns_put64(bytes, value);
    *hash = zns_hash_bytes(*hash, bytes, sizeof bytes);
}

void zns_hash_float(uint64_t *hash, float value)
{
    uint8_t bytes[4];
    zns_put_float(bytes, value);
    *hash = zns_hash_bytes(*hash, bytes, sizeof bytes);
}

void zns_hash_entity(uint64_t *hash, const struct znetsess_entity *entity)
{
    zns_hash_u64(hash, entity->id);
    zns_hash_u64(hash, entity->region_id);
    zns_hash_float(hash, entity->position.x);
    zns_hash_float(hash, entity->position.y);
    zns_hash_float(hash, entity->position.z);
    zns_hash_float(hash, entity->velocity.x);
    zns_hash_float(hash, entity->velocity.y);
    zns_hash_float(hash, entity->velocity.z);
    zns_hash_u32(hash, entity->flags);
}
