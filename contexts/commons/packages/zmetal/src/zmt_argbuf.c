/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zmt_internal.h"

static bool table_storage(const void *table, size_t table_size, const void *slots,
                          size_t count, size_t stride)
{
    return count && zmt_span(table, 1, table_size) && zmt_span(slots, count, stride) &&
           !zmt_overlap(table, table_size, slots, count * stride);
}

static bool residency_valid(const zmt_residency_set *set)
{
    return zmt_span(set, 1, sizeof *set) && set->count <= set->capacity &&
           table_storage(set, sizeof *set, set->slots, set->capacity, sizeof *set->slots);
}

static bool argbuf_valid(const zmt_argbuf *table)
{
    return zmt_span(table, 1, sizeof *table) && table->count <= table->capacity &&
           table_storage(table, sizeof *table, table->slots, table->capacity, sizeof *table->slots);
}

static bool ref_valid(const zmt_residency_set *set, zmt_resource_ref ref)
{
    return ref.id < set->capacity && ref.generation &&
           ref.kind >= ZMT_BUFFER && ref.kind <= ZMT_ACCELERATION;
}

static const zmt_resident *resident(const zmt_residency_set *set, zmt_resource_ref ref)
{
    if (!ref_valid(set, ref))
        return NULL;
    const zmt_resident *slot = set->slots + ref.id;
    return slot->kind == ref.kind && slot->generation == ref.generation && slot->token
        ? slot : NULL;
}

zmt_status zmt_residency_init(zmt_residency_set *set, zmt_resident *slots, size_t count)
{
    if (count - 1 > UINT32_MAX ||
        !table_storage(set, sizeof *set, slots, count, sizeof *slots))
        return ZMT_INVALID;
    memset(slots, 0, count * sizeof *slots);
    *set = (zmt_residency_set){ .slots = slots, .capacity = count };
    return ZMT_OK;
}

zmt_status zmt_residency_register(zmt_residency_set *set, zmt_resource_ref ref, uint64_t token)
{
    if (!residency_valid(set) || !ref_valid(set, ref) || !token)
        return ZMT_INVALID;
    zmt_resident *slot = set->slots + ref.id;
    if (slot->kind != ZMT_RESOURCE_NONE || ref.generation <= slot->generation)
        return ZMT_STALE;
    if (set->count == set->capacity)
        return ZMT_FULL;
    *slot = (zmt_resident){ .token = token, .generation = ref.generation, .kind = ref.kind };
    ++set->count;
    return ZMT_OK;
}

zmt_status zmt_residency_unregister(zmt_residency_set *set, zmt_resource_ref ref)
{
    if (!residency_valid(set) || !ref_valid(set, ref))
        return ZMT_INVALID;
    if (!resident(set, ref) || !set->count)
        return ZMT_STALE;
    set->slots[ref.id] = (zmt_resident){ .generation = ref.generation };
    --set->count;
    return ZMT_OK;
}

zmt_status zmt_argbuf_init(zmt_argbuf *table, zmt_descriptor *slots, size_t count)
{
    if (!table_storage(table, sizeof *table, slots, count, sizeof *slots))
        return ZMT_INVALID;
    memset(slots, 0, count * sizeof *slots);
    *table = (zmt_argbuf){ .slots = slots, .capacity = count };
    return ZMT_OK;
}

static bool tables_disjoint(const zmt_argbuf *table, const zmt_residency_set *set)
{
    size_t table_bytes = table->capacity * sizeof *table->slots;
    size_t set_bytes = set->capacity * sizeof *set->slots;
    return !zmt_overlap(table, sizeof *table, set, sizeof *set) &&
           !zmt_overlap(table, sizeof *table, set->slots, set_bytes) &&
           !zmt_overlap(table->slots, table_bytes, set, sizeof *set) &&
           !zmt_overlap(table->slots, table_bytes, set->slots, set_bytes);
}

zmt_status zmt_argbuf_set(zmt_argbuf *table, size_t index, const zmt_residency_set *set,
                          zmt_resource_ref ref)
{
    if (!argbuf_valid(table) || !residency_valid(set) || !tables_disjoint(table, set))
        return ZMT_INVALID;
    if (index >= table->capacity)
        return ZMT_FULL;
    const zmt_resident *slot = resident(set, ref);
    if (!slot)
        return ZMT_STALE;
    zmt_descriptor *entry = table->slots + index;
    if (entry->ref.kind == ZMT_RESOURCE_NONE) {
        if (table->count == table->capacity)
            return ZMT_FULL;
        ++table->count;
    }
    *entry = (zmt_descriptor){ .token = slot->token, .ref = ref };
    return ZMT_OK;
}

zmt_status zmt_argbuf_validate(const zmt_argbuf *table, const zmt_residency_set *set)
{
    if (!argbuf_valid(table) || !residency_valid(set) || !tables_disjoint(table, set))
        return ZMT_INVALID;
    size_t live = 0;
    for (size_t i = 0; i < table->capacity; ++i) {
        const zmt_descriptor *entry = table->slots + i;
        if (entry->ref.kind == ZMT_RESOURCE_NONE) {
            if (entry->token || entry->ref.id || entry->ref.generation)
                return ZMT_INVALID;
            continue;
        }
        const zmt_resident *slot = resident(set, entry->ref);
        if (!slot || entry->token != slot->token)
            return ZMT_STALE;
        ++live;
    }
    return live == table->count ? ZMT_OK : ZMT_INVALID;
}
