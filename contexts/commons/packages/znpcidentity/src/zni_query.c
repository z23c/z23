/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zni_internal.h"

static bool matches(const zni_resident *resident, zni_filter filter, uint64_t value)
{
    switch (filter) {
    case ZNI_FILTER_HOME: return resident->home_building_id == value;
    case ZNI_FILTER_WORKPLACE: return resident->workplace_building_id == value;
    case ZNI_FILTER_HOUSEHOLD: return resident->household_id == value;
    case ZNI_FILTER_OCCUPATION: return resident->occupation == (zni_occupation)value;
    default: return false;
    }
}

static size_t match_count(const zni_registry *registry, zni_filter filter,
                          uint64_t value)
{
    size_t count = 0;
    for (size_t i = 0; i < registry->capacity; ++i)
        if (registry->slots[i].active &&
            matches(&registry->slots[i].resident, filter, value))
            ++count;
    return count;
}

static void insert_sorted(const zni_registry *registry, zcontract_handle *out,
                          size_t used, size_t slot)
{
    size_t position = used;
    while (position) {
        size_t previous = zcontract_handle_unpack(out[position - 1]).index;
        if (registry->slots[previous].resident.resident_id <
            registry->slots[slot].resident.resident_id)
            break;
        out[position] = out[position - 1];
        --position;
    }
    out[position] = registry->slots[slot].handle;
}

zni_err zni_query(const zni_registry *registry, zni_filter filter,
                  uint64_t value, zcontract_handle *out, size_t out_capacity,
                  size_t *out_count)
{
    if (!zni_shape(registry) || !out || !out_count ||
        filter < ZNI_FILTER_HOME || filter > ZNI_FILTER_OCCUPATION ||
        (filter == ZNI_FILTER_OCCUPATION && value >= ZNI_OCCUPATION_COUNT))
        return ZNI_INVALID_ARG;
    size_t count = match_count(registry, filter, value);
    if (count > out_capacity)
        return ZNI_CAPACITY;
    size_t used = 0;
    for (size_t i = 0; i < registry->capacity; ++i) {
        if (!registry->slots[i].active ||
            !matches(&registry->slots[i].resident, filter, value))
            continue;
        insert_sorted(registry, out, used, i);
        ++used;
    }
    *out_count = used;
    return ZNI_OK;
}
