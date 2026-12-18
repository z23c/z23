/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zns_internal.h"

#include <string.h>

static void put_u32(uint8_t out[4], uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        out[i] = (uint8_t)(value >> (i * 8));
}

static void put_u64(uint8_t out[8], uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        out[i] = (uint8_t)(value >> (i * 8));
}

static uint64_t hash_update(uint64_t hash, const void *data, size_t size)
{
    const uint8_t *bytes = data;
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ bytes[i]) * ZNS_FNV_PRIME;
    return hash;
}

uint64_t zns_fnv1a(const void *data, size_t size)
{
    if (!data && size)
        return 0;
    return hash_update(ZNS_FNV_OFFSET, data, size);
}

static uint64_t avalanche(uint64_t value)
{
    value = (value ^ (value >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)) * UINT64_C(0x94d049bb133111eb);
    return value ^ (value >> 31);
}

int32_t zns_jitter_for_key(uint64_t resident_id, uint64_t day_index,
                           uint64_t key_index, uint32_t jitter_sec)
{
    uint8_t key[24];
    uint64_t hash;
    uint32_t span;
    if (!jitter_sec || jitter_sec >= ZNS_DAY_SECONDS)
        return 0;
    put_u64(key, resident_id);
    put_u64(key + 8, day_index);
    put_u64(key + 16, key_index);
    hash = avalanche(zns_fnv1a(key, sizeof key) + UINT64_C(0x9e3779b97f4a7c15));
    span = jitter_sec * 2u + 1u;
    return (int32_t)(hash % span) - (int32_t)jitter_sec;
}

int32_t zns_jitter(uint64_t resident_id, uint64_t day_index,
                   uint32_t block_index, uint32_t jitter_sec)
{
    return zns_jitter_for_key(resident_id, day_index, block_index, jitter_sec);
}

static uint64_t digest_u32(uint64_t hash, uint32_t value)
{
    uint8_t bytes[4];
    put_u32(bytes, value);
    return hash_update(hash, bytes, sizeof bytes);
}

static uint64_t digest_u64(uint64_t hash, uint64_t value)
{
    uint8_t bytes[8];
    put_u64(bytes, value);
    return hash_update(hash, bytes, sizeof bytes);
}

static uint64_t digest_double(uint64_t hash, double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    return digest_u64(hash, bits);
}

uint64_t zns_state_digest(const zns_state *state, uint64_t seed)
{
    uint64_t hash = seed;
    if (!state)
        return 0;
    hash = digest_u32(hash, (uint32_t)state->activity_kind);
    hash = digest_u32(hash, (uint32_t)state->scheduled_activity_kind);
    hash = digest_u32(hash, (uint32_t)state->next_activity_kind);
    hash = digest_u32(hash, state->location_id);
    hash = digest_u32(hash, state->origin_location_id);
    hash = digest_u32(hash, state->destination_location_id);
    hash = digest_u32(hash, state->next_location_id);
    hash = digest_u32(hash, state->block_index);
    hash = digest_u32(hash, state->override_index);
    hash = digest_u64(hash, state->day_index);
    hash = digest_double(hash, state->time_until_next_sec);
    hash = digest_double(hash, state->transit_progress);
    hash = digest_u32(hash, state->in_transit);
    hash = digest_u32(hash, state->weather_sheltered);
    return hash;
}
