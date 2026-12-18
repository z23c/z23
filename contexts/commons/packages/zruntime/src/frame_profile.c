/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Rolling timing window with nearest-rank percentiles.
 */
#include "zruntime/zruntime.h"
#include "zrt_internal.h"

#include <string.h>

zrt_status zrt_profile_init(zrt_profile *profile, uint32_t budget_us)
{
    if (!profile)
        return ZRT_ERR_ARG;
    memset(profile, 0, sizeof *profile);
    if (budget_us == 0)
        return ZRT_ERR_ARG;
    profile->budget_us = budget_us;
    return ZRT_OK;
}

zrt_status zrt_profile_record(zrt_profile *profile,
                              const uint32_t phase_us[ZRT_PHASE_COUNT],
                              uint32_t frame_us)
{
    if (!profile || !phase_us || profile->budget_us == 0)
        return ZRT_ERR_ARG;
    for (int p = 0; p < ZRT_PHASE_COUNT; p++)
        profile->samples[p][profile->head] = phase_us[p];
    profile->samples[ZRT_SERIES_FRAME][profile->head] = frame_us;
    profile->head = (profile->head + 1u) % ZRT_PROFILE_WINDOW;
    if (profile->count < ZRT_PROFILE_WINDOW)
        profile->count++;
    if (profile->frames < UINT64_MAX)
        profile->frames++;
    if (frame_us > profile->budget_us && profile->overruns < UINT64_MAX)
        profile->overruns++;
    return ZRT_OK;
}

static void zrt_sort(uint32_t *values, uint32_t count)
{
    for (uint32_t i = 1; i < count; i++) {
        uint32_t value = values[i];
        uint32_t j = i;
        for (; j > 0 && values[j - 1] > value; j--)
            values[j] = values[j - 1];
        values[j] = value;
    }
}

/* Smallest sample with at least percent% of the window at or below it. */
static uint32_t zrt_rank(const uint32_t *sorted, uint32_t count,
                         uint32_t percent)
{
    uint32_t rank = (count * percent + 99u) / 100u;
    return sorted[rank - 1u];
}

zrt_status zrt_profile_stats(const zrt_profile *profile, uint32_t series,
                             zrt_stats *out)
{
    if (!out)
        return ZRT_ERR_ARG;
    memset(out, 0, sizeof *out);
    if (!profile || series > ZRT_SERIES_FRAME ||
        profile->count > ZRT_PROFILE_WINDOW)
        return ZRT_ERR_ARG;
    uint32_t count = profile->count;
    if (count == 0)
        return ZRT_OK;
    uint32_t sorted[ZRT_PROFILE_WINDOW];
    memcpy(sorted, profile->samples[series], count * sizeof *sorted);
    zrt_sort(sorted, count);
    out->count = count;
    out->p50_us = zrt_rank(sorted, count, 50);
    out->p95_us = zrt_rank(sorted, count, 95);
    out->p99_us = zrt_rank(sorted, count, 99);
    out->max_us = sorted[count - 1u];
    for (uint32_t i = 0; i < count; i++)
        if (sorted[i] > profile->budget_us)
            out->over_budget++;
    return ZRT_OK;
}

uint64_t zrt_digest(const zrt_profile *profile)
{
    uint64_t hash = zrt_mix_seed;
    if (!profile)
        return hash;
    hash = zrt_mix(hash, profile->budget_us);
    hash = zrt_mix(hash, profile->frames);
    hash = zrt_mix(hash, profile->overruns);
    uint32_t oldest = profile->count < ZRT_PROFILE_WINDOW ? 0u : profile->head;
    for (uint32_t i = 0; i < profile->count; i++) {
        uint32_t at = (oldest + i) % ZRT_PROFILE_WINDOW;
        for (uint32_t s = 0; s <= ZRT_SERIES_FRAME; s++)
            hash = zrt_mix(hash, profile->samples[s][at]);
    }
    return hash;
}
