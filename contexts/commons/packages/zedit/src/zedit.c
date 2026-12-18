/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * World storage, canonical ordering, aliasing checks and the digest.
 */
#include "zedit_internal.h"

#include <float.h>
#include <limits.h>
#include <string.h>

static_assert(CHAR_BIT == 8 && sizeof(double) == 8 && DBL_MANT_DIG == 53,
              "zedit digests IEEE binary64 bits");

bool zedit_array_fits(uint32_t n, size_t width)
{
    return n && n <= SIZE_MAX / width;
}

bool zedit_spans_overlap(const zedit_span *spans, uint32_t n)
{
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t j = i + 1u; j < n; ++j) {
            uintptr_t a = (uintptr_t)spans[i].base;
            uintptr_t b = (uintptr_t)spans[j].base;
            if (a < b + spans[j].bytes && b < a + spans[i].bytes)
                return true;
        }
    }
    return false;
}

uint32_t zedit_lower_bound(const zedit_entity *list, uint32_t count,
                           uint32_t id)
{
    uint32_t lo = 0u, hi = count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (list[mid].id < id)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return lo;
}

zedit_entity *zedit_find(zedit_entity *list, uint32_t count, uint32_t id)
{
    uint32_t i = zedit_lower_bound(list, count, id);
    return (i < count && list[i].id == id) ? &list[i] : NULL;
}

void zedit_insert(zedit_entity *list, uint32_t *count,
                  const zedit_entity *entity)
{
    uint32_t i = zedit_lower_bound(list, *count, entity->id);
    memmove(list + i + 1, list + i, (size_t)(*count - i) * sizeof *list);
    list[i] = *entity;
    ++*count;
}

void zedit_remove(zedit_entity *list, uint32_t *count, uint32_t id)
{
    uint32_t i = zedit_lower_bound(list, *count, id);
    if (i == *count || list[i].id != id)
        return;
    memmove(list + i, list + i + 1, (size_t)(*count - i - 1u) * sizeof *list);
    --*count;
}

int zedit_world_init(zedit_world *world, zedit_entity *storage, uint32_t cap)
{
    if (!world || !storage || !zedit_array_fits(cap, sizeof *storage))
        return ZEDIT_ERR_ARGS;
    zedit_span spans[] = {{world, sizeof *world},
                          {storage, (size_t)cap * sizeof *storage}};
    if (zedit_spans_overlap(spans, 2u))
        return ZEDIT_ERR_ALIAS;
    *world = (zedit_world){.entities = storage, .cap = cap};
    return ZEDIT_OK;
}

int zedit_frame_begin(zedit_world *world)
{
    if (!world)
        return ZEDIT_ERR_ARGS;
    if (world->frame_open)
        return ZEDIT_ERR_BUSY;
    world->frame_open = 1u;
    return ZEDIT_OK;
}

int zedit_frame_end(zedit_world *world)
{
    if (!world || !world->frame_open)
        return ZEDIT_ERR_ARGS;
    world->frame_open = 0u;
    return ZEDIT_OK;
}

static uint64_t fold(uint64_t hash, uint64_t word)
{
    for (unsigned i = 0; i < 8u; ++i) {
        hash = (hash ^ (word & 255u)) * UINT64_C(0x100000001b3);
        word >>= 8;
    }
    return hash;
}

static uint64_t fold_doubles(uint64_t hash, const double *v, unsigned n)
{
    for (unsigned i = 0; i < n; ++i) {
        uint64_t bits;
        memcpy(&bits, &v[i], sizeof bits);
        hash = fold(hash, bits);
    }
    return hash;
}

static uint64_t fold_entity(uint64_t hash, const zedit_entity *e)
{
    hash = fold(hash, e->id);
    hash = fold(hash, e->generation);
    hash = fold(hash, e->parent_id);
    hash = fold(hash, e->material_id);
    hash = fold(hash, e->tag_mask);
    hash = fold_doubles(hash, e->pos, 3u);
    hash = fold_doubles(hash, e->rot_quat, 4u);
    hash = fold_doubles(hash, e->scale, 3u);
    for (unsigned i = 0; i < ZEDIT_HASH_BYTES; ++i)
        hash = fold(hash, e->asset_hash[i]);
    return hash;
}

uint64_t zedit_digest(const zedit_world *world)
{
    if (!world || !world->entities)
        return 0u;
    uint64_t hash = fold(UINT64_C(0xcbf29ce484222325), world->count);
    for (uint32_t i = 0; i < world->count; ++i)
        hash = fold_entity(hash, &world->entities[i]);
    return hash;
}
