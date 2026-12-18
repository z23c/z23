/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zns_internal.h"

#include <math.h>

zns_err zns_block_validate(const zns_block *block)
{
    if (!block)
        return ZNS_INVALID_ARG;
    if (block->start_sec >= ZNS_DAY_SECONDS || block->end_sec >= ZNS_DAY_SECONDS)
        return ZNS_OUT_OF_RANGE;
    if (block->travel_duration_sec >= ZNS_DAY_SECONDS)
        return ZNS_OUT_OF_RANGE;
    if (block->punctuality_jitter_sec >= ZNS_DAY_SECONDS)
        return ZNS_OUT_OF_RANGE;
    if (!block->day_mask || (block->day_mask & ~ZNS_ALL_DAYS))
        return ZNS_OUT_OF_RANGE;
    if ((unsigned)block->activity_kind > (unsigned)ZNS_EVENT)
        return ZNS_OUT_OF_RANGE;
    return ZNS_OK;
}

zns_err zns_schedule_validate(const zns_schedule *schedule)
{
    if (!schedule)
        return ZNS_INVALID_ARG;
    if (schedule->block_count && !schedule->blocks)
        return ZNS_INVALID_ARG;
    if (schedule->block_count > UINT32_MAX)
        return ZNS_OVERFLOW;
    for (size_t i = 0; i < schedule->block_count; ++i) {
        zns_err error = zns_block_validate(&schedule->blocks[i]);
        if (error != ZNS_OK)
            return error;
    }
    return ZNS_OK;
}

zns_err zns_overrides_validate(const zns_override overrides[], size_t count)
{
    if (count && !overrides)
        return ZNS_INVALID_ARG;
    if (count > UINT32_MAX)
        return ZNS_OVERFLOW;
    for (size_t i = 0; i < count; ++i) {
        zns_err error = zns_block_validate(&overrides[i].block);
        if (error != ZNS_OK)
            return error;
    }
    return ZNS_OK;
}

bool zns_world_valid(double world_time_sec)
{
    return isfinite(world_time_sec) && world_time_sec >= 0.0
        && world_time_sec / (double)ZNS_DAY_SECONDS < 0x1p64;
}

bool zns_weather_valid(uint32_t weather_flags)
{
    return !(weather_flags & ~(ZNS_WEATHER_HEAVY_RAIN | ZNS_WEATHER_SEVERE_STORM));
}

bool zns_overlap(const void *a, size_t a_size, const void *b, size_t b_size)
{
    uintptr_t ap;
    uintptr_t bp;
    if (!a || !b || !a_size || !b_size)
        return false;
    ap = (uintptr_t)a;
    bp = (uintptr_t)b;
    return ap < bp ? bp - ap < a_size : ap - bp < b_size;
}
