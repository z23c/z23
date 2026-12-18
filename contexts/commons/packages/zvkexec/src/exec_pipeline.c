/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zve_internal.h"
#include <string.h>

static bool color_format(zve_format format)
{
    return (uint32_t)format - (uint32_t)ZVE_FORMAT_RGBA8_UNORM <=
           (uint32_t)(ZVE_FORMAT_RGBA16_FLOAT - ZVE_FORMAT_RGBA8_UNORM);
}

static bool valid_formats(const zve_pso_desc *d)
{
    if (!color_format(d->color_formats[0]))
        return false;
    for (uint32_t i = 1; i < ZVE_COLOR_TARGETS; ++i)
        if (d->color_formats[i] != ZVE_FORMAT_UNDEFINED &&
            !color_format(d->color_formats[i]))
            return false;
    if (d->depth_format != ZVE_FORMAT_UNDEFINED &&
        d->depth_format != ZVE_FORMAT_D32_FLOAT)
        return false;
    return d->depth_op_reversed_z == ZVE_DEPTH_DISABLED ||
           d->depth_format == ZVE_FORMAT_D32_FLOAT;
}

static bool valid_samples(uint8_t samples)
{
    return samples == 1 || samples == 2 || samples == 4 || samples == 8;
}

static bool valid_pso(const zve_pso_desc *d)
{
    if (!d || d->vertex_layout != ZVE_VERTEX_POSITION_COLOR ||
        (uint32_t)d->blend_mode > ZVE_BLEND_ADDITIVE ||
        (uint32_t)d->depth_op_reversed_z > ZVE_DEPTH_ALWAYS ||
        (uint32_t)d->cull_mode > ZVE_CULL_FRONT)
        return false;
    return valid_formats(d) && valid_samples(d->msaa_samples);
}

static size_t put32(uint8_t *bytes, size_t at, uint32_t value)
{
    bytes[at] = (uint8_t)value;
    bytes[at + 1] = (uint8_t)(value >> 8);
    bytes[at + 2] = (uint8_t)(value >> 16);
    bytes[at + 3] = (uint8_t)(value >> 24);
    return at + 4;
}

static size_t canonical(const zve_pso_desc *d, uint8_t bytes[64])
{
    size_t at = 0;
    at = put32(bytes, at, (uint32_t)d->vertex_layout);
    at = put32(bytes, at, (uint32_t)d->blend_mode);
    at = put32(bytes, at, (uint32_t)d->depth_op_reversed_z);
    at = put32(bytes, at, (uint32_t)d->cull_mode);
    for (uint32_t i = 0; i < ZVE_COLOR_TARGETS; ++i)
        at = put32(bytes, at, (uint32_t)d->color_formats[i]);
    at = put32(bytes, at, (uint32_t)d->depth_format);
    at = put32(bytes, at, d->msaa_samples);
    return at;
}

static void make_key(const zve_pso_desc *d, zve_pso_key *key)
{
    uint8_t bytes[64];
    size_t size = canonical(d, bytes);
    zve_sha3_256(bytes, size, key->sha3);
    key->fnv = zve_fnv_bytes(UINT64_C(14695981039346656037), bytes, size);
}

static bool same_desc(const zve_pso_desc *a, const zve_pso_desc *b)
{
    if (a->vertex_layout != b->vertex_layout || a->blend_mode != b->blend_mode ||
        a->depth_op_reversed_z != b->depth_op_reversed_z ||
        a->cull_mode != b->cull_mode || a->depth_format != b->depth_format ||
        a->msaa_samples != b->msaa_samples)
        return false;
    for (uint32_t i = 0; i < ZVE_COLOR_TARGETS; ++i)
        if (a->color_formats[i] != b->color_formats[i])
            return false;
    return true;
}

static int find_entry(const zve_pso_cache *cache, const zve_pso_desc *desc,
                      const zve_pso_key *key)
{
    for (uint32_t i = 0; i < ZVE_MAX_PSOS; ++i) {
        const zve_pso_entry *e = &cache->entries[i];
        if (e->occupied && e->key.fnv == key->fnv &&
            !memcmp(e->key.sha3, key->sha3, sizeof(key->sha3)) &&
            same_desc(&e->desc, desc))
            return (int)i;
    }
    return -1;
}

static uint32_t victim(const zve_pso_cache *cache)
{
    uint32_t slot = 0;
    for (uint32_t i = 0; i < ZVE_MAX_PSOS; ++i)
        if (!cache->entries[i].occupied)
            return i;
    for (uint32_t i = 1; i < ZVE_MAX_PSOS; ++i)
        if (cache->entries[i].last_used < cache->entries[slot].last_used)
            slot = i;
    return slot;
}

void zve_pso_cache_init(zve_pso_cache *cache)
{
    if (cache)
        memset(cache, 0, sizeof(*cache));
}

bool zve_pso_acquire(zve_pso_cache *cache, const zve_pso_desc *desc,
                     zve_pso_handle *handle)
{
    zve_pso_key key;
    if (!handle)
        return false;
    *handle = (zve_pso_handle){0};
    if (!cache || !valid_pso(desc))
        return false;
    make_key(desc, &key);
    int found = find_entry(cache, desc, &key);
    ++cache->clock;
    if (found >= 0) {
        zve_pso_entry *e = &cache->entries[found];
        ++cache->hits;
        e->last_used = cache->clock;
        *handle = (zve_pso_handle){.slot = (uint32_t)found, .generation = e->generation};
        return true;
    }
    ++cache->misses;
    uint32_t slot = victim(cache);
    zve_pso_entry *e = &cache->entries[slot];
    if (e->occupied)
        ++cache->evictions;
    ++e->generation;
    if (!e->generation)
        ++e->generation;
    e->key = key;
    e->desc = *desc;
    e->last_used = cache->clock;
    e->occupied = true;
    *handle = (zve_pso_handle){.slot = slot, .generation = e->generation};
    return true;
}

const zve_pso_desc *zve_pso_get(const zve_pso_cache *cache,
                                zve_pso_handle handle)
{
    if (!cache || handle.slot >= ZVE_MAX_PSOS)
        return NULL;
    const zve_pso_entry *e = &cache->entries[handle.slot];
    if (!e->occupied || e->generation != handle.generation)
        return NULL;
    return &e->desc;
}

bool zve_pso_compatible(const zve_pso_desc *desc, zve_format color,
                        zve_format depth)
{
    if (!valid_pso(desc) || desc->color_formats[0] != color ||
        desc->depth_format != depth)
        return false;
    for (uint32_t i = 1; i < ZVE_COLOR_TARGETS; ++i)
        if (desc->color_formats[i] != ZVE_FORMAT_UNDEFINED)
            return false;
    return true;
}
