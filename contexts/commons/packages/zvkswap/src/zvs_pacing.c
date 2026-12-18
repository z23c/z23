/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvkswap/zvkswap.h"

void zvs_pacing_add(zvs_pacing_tracker *tracker, zvs_metric metric, uint64_t ns)
{
    if (!tracker || (unsigned)metric >= ZVS_METRICS) return;
    unsigned next = tracker->next[metric];
    tracker->samples[metric][next] = ns;
    tracker->next[metric] = (next + 1) % ZVS_PACING_SAMPLES;
    if (tracker->count[metric] < ZVS_PACING_SAMPLES) ++tracker->count[metric];
}

static void insert(uint64_t *sorted, unsigned count, uint64_t sample)
{
    while (count && sorted[count - 1] > sample) {
        sorted[count] = sorted[count - 1];
        --count;
    }
    sorted[count] = sample;
}

static uint64_t percentile(const uint64_t *sorted, unsigned count, unsigned p)
{
    return sorted[(p * count + 99) / 100 - 1];
}

zvs_pacing_stats zvs_pacing_get(const zvs_pacing_tracker *tracker, zvs_metric metric)
{
    zvs_pacing_stats stats = {0};
    if (!tracker || (unsigned)metric >= ZVS_METRICS) return stats;
    stats.count = tracker->count[metric];
    if (!stats.count) return stats;
    uint64_t sorted[ZVS_PACING_SAMPLES];
    for (unsigned i = 0; i < stats.count; ++i) {
        uint64_t sample = tracker->samples[metric][i];
        insert(sorted, i, sample);
        stats.over_16_7_ms += sample > 16700000;
        stats.over_25_ms += sample > 25000000;
    }
    stats.p50_ns = percentile(sorted, stats.count, 50);
    stats.p95_ns = percentile(sorted, stats.count, 95);
    stats.p99_ns = percentile(sorted, stats.count, 99);
    return stats;
}

bool zvs_timestamp_elapsed(uint64_t start, uint64_t end, unsigned valid_bits,
                           double period_ns, uint64_t *elapsed_ns)
{
    if (!elapsed_ns || !valid_bits || valid_bits > 64 || !(period_ns > 0 && period_ns < 0x1p64))
        return false;
    uint64_t mask = UINT64_MAX >> (64 - valid_bits);
    long double ns = (long double)((end - start) & mask) * period_ns;
    if (ns >= 0x1p64L) return false;
    *elapsed_ns = (uint64_t)ns;
    return true;
}
