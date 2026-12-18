/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsd_internal.h"

zsd_config zsimdetail_default_config(void)
{
    return (zsd_config){
        .reference_distance_m = 50.0,
        .reference_speed_mps = 20.0,
        .hysteresis = 0.06,
        .max_skip_ticks = 60
    };
}

static bool storage_ok(const zsd_allocator *allocator,
                       const zsd_record *records, size_t capacity)
{
    return allocator && records && capacity > 0 &&
           capacity <= SIZE_MAX / sizeof(*records) &&
           (uintptr_t)records % alignof(zsd_record) == 0 &&
           !zsd_overlap(allocator, sizeof(*allocator),
                        records, capacity * sizeof(*records));
}

enum zcontract_err zsimdetail_init(zsd_allocator *allocator,
                                   zsd_record *records, size_t capacity,
                                   const zsd_config *config)
{
    if (!storage_ok(allocator, records, capacity) || !config)
        return ZCONTRACT_INVALID_ARG;
    size_t bytes = capacity * sizeof(*records);
    if (zsd_overlap(config, sizeof(*config), allocator, sizeof(*allocator)) ||
        zsd_overlap(config, sizeof(*config), records, bytes))
        return ZCONTRACT_INVALID_ARG;
    if (!zsd_config_ok(config)) return ZCONTRACT_OUT_OF_RANGE;

    memset(records, 0, bytes);
    *allocator = (zsd_allocator){
        .config = *config, .records = records, .capacity = capacity,
        .magic = ZSD_MAGIC
    };
    return ZCONTRACT_OK;
}

static bool desc_separate(const zsd_allocator *allocator,
                          const zsd_entity_desc *desc)
{
    size_t bytes = allocator->capacity * sizeof(*allocator->records);

    return desc && !zsd_overlap(desc, sizeof(*desc), allocator,
                                sizeof(*allocator)) &&
           !zsd_overlap(desc, sizeof(*desc), allocator->records, bytes);
}

enum zcontract_err zsimdetail_add(zsd_allocator *allocator,
                                  const zsd_entity_desc *desc)
{
    if (!zsd_ready(allocator) || !desc_separate(allocator, desc))
        return ZCONTRACT_INVALID_ARG;
    zsd_entity_desc copy = *desc;
    if (!zsd_desc_ok(&copy)) return ZCONTRACT_OUT_OF_RANGE;
    if (zsd_find(allocator, copy.entity) != SIZE_MAX)
        return ZCONTRACT_DENIED;

    size_t free_slot = SIZE_MAX;
    for (size_t i = 0; i < allocator->capacity; ++i) {
        if (!allocator->records[i].used) {
            free_slot = i;
            break;
        }
    }
    if (free_slot == SIZE_MAX) return ZCONTRACT_CAPACITY;
    allocator->records[free_slot] = (zsd_record){
        .desc = copy, .tier = ZSD_DORMANT_STAT, .used = true
    };
    ++allocator->count;
    return ZCONTRACT_OK;
}

enum zcontract_err zsimdetail_update(zsd_allocator *allocator,
                                     const zsd_entity_desc *desc)
{
    if (!zsd_ready(allocator) || !desc_separate(allocator, desc))
        return ZCONTRACT_INVALID_ARG;
    zsd_entity_desc copy = *desc;
    if (!zsd_desc_ok(&copy)) return ZCONTRACT_OUT_OF_RANGE;
    size_t slot = zsd_find(allocator, copy.entity);
    if (slot == SIZE_MAX) return ZCONTRACT_NOT_FOUND;
    allocator->records[slot].desc = copy;
    return ZCONTRACT_OK;
}

enum zcontract_err zsimdetail_remove(zsd_allocator *allocator,
                                     uint64_t entity)
{
    if (!zsd_ready(allocator) || !entity) return ZCONTRACT_INVALID_ARG;
    size_t slot = zsd_find(allocator, entity);
    if (slot == SIZE_MAX) return ZCONTRACT_NOT_FOUND;
    memset(&allocator->records[slot], 0, sizeof(allocator->records[slot]));
    --allocator->count;
    return ZCONTRACT_OK;
}

enum zcontract_err zsimdetail_get(const zsd_allocator *allocator,
                                  uint64_t entity, zsd_entity_state *out)
{
    if (!zsd_ready(allocator) || !entity || !out)
        return ZCONTRACT_INVALID_ARG;
    size_t bytes = allocator->capacity * sizeof(*allocator->records);
    if (zsd_overlap(out, sizeof(*out), allocator, sizeof(*allocator)) ||
        zsd_overlap(out, sizeof(*out), allocator->records, bytes))
        return ZCONTRACT_INVALID_ARG;
    size_t slot = zsd_find(allocator, entity);
    if (slot == SIZE_MAX) return ZCONTRACT_NOT_FOUND;

    const zsd_record *record = &allocator->records[slot];
    uint32_t stride = zsimdetail_stride(record->tier);
    *out = (zsd_entity_state){
        .tier = record->tier, .entity_index = slot,
        .importance = record->importance, .dt_accum = record->dt_accum,
        .phase = stride ? (uint32_t)(slot % stride) : 0,
        .skip_ticks = record->skip_ticks
    };
    return ZCONTRACT_OK;
}
