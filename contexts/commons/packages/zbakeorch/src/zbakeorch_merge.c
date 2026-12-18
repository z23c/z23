/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbakeorch/zbakeorch.h"

#include <math.h>

static bool radiance_is_valid(const struct zbakeorch_shard *shard)
{
    uint64_t count = shard->unit.key.sample_count;
    if (!shard->radiance || count > (uint64_t)(SIZE_MAX / 3u))
        return false;
    for (uint64_t i = 0u; i < count; ++i) {
        for (size_t c = 0u; c < 3u; ++c) {
            double value = shard->radiance[(size_t)i * 3u + c];
            if (!isfinite(value) || value < 0.0)
                return false;
        }
    }
    return true;
}

static bool ranges_overlap(const struct zbakeorch_work_key *a,
                           const struct zbakeorch_work_key *b)
{
    return a->sample_start < b->sample_start + b->sample_count &&
           b->sample_start < a->sample_start + a->sample_count;
}

static bool merge_shape_is_valid(const struct zbakeorch_shard *shards,
                                 size_t count)
{
    const struct zbakeorch_work_key *target = &shards[0].unit.key;
    uint64_t total = 0u;
    for (size_t i = 0u; i < count; ++i) {
        const struct zbakeorch_work_unit *unit = &shards[i].unit;
        if (!zbakeorch_unit_is_valid(unit) || !radiance_is_valid(&shards[i]) ||
            !zbakeorch_same_target(target, &unit->key) ||
            total > UINT64_MAX - unit->key.sample_count)
            return false;
        total += unit->key.sample_count;
        for (size_t j = 0u; j < i; ++j)
            if (ranges_overlap(&unit->key, &shards[j].unit.key))
                return false;
    }
    return true;
}

static size_t next_shard(const struct zbakeorch_shard *shards, size_t count,
                         bool have_previous, uint64_t previous)
{
    size_t best = count;
    for (size_t i = 0u; i < count; ++i) {
        uint64_t start = shards[i].unit.key.sample_start;
        if (have_previous && start <= previous)
            continue;
        if (best == count || start < shards[best].unit.key.sample_start)
            best = i;
    }
    return best;
}

static bool add_compensated(double *sum, double *compensation, double value)
{
    double adjusted = value - *compensation;
    double next = *sum + adjusted;
    if (!isfinite(next))
        return false;
    double error = (next - *sum) - adjusted;
    if (!isfinite(error))
        return false;
    *sum = next;
    *compensation = error;
    return true;
}

static bool accumulate(const struct zbakeorch_shard *shard,
                       struct zbakeorch_merge_result *result)
{
    uint64_t count = shard->unit.key.sample_count;
    for (uint64_t i = 0u; i < count; ++i) {
        for (size_t c = 0u; c < 3u; ++c) {
            double value = shard->radiance[(size_t)i * 3u + c];
            if (!add_compensated(&result->sum[c], &result->compensation[c], value))
                return false;
        }
    }
    result->sample_count += count;
    return true;
}

bool zbakeorch_merge_canonical(const struct zbakeorch_shard *shards,
                               size_t shard_count,
                               struct zbakeorch_merge_result *out)
{
    if (!shards || !out || shard_count == 0u ||
        !merge_shape_is_valid(shards, shard_count))
        return false;
    struct zbakeorch_merge_result result = {0};
    uint64_t previous = 0u;
    bool have_previous = false;
    for (size_t emitted = 0u; emitted < shard_count; ++emitted) {
        size_t next = next_shard(shards, shard_count, have_previous, previous);
        if (next == shard_count || !accumulate(&shards[next], &result))
            return false;
        previous = shards[next].unit.key.sample_start;
        have_previous = true;
    }
    *out = result;
    return true;
}
