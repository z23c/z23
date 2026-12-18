/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpb_internal.h"

#include <string.h>

static bool stats_valid(const struct zpb_stats *stats, size_t count)
{
    if (!stats || stats->count != count || !count || count > UINT32_MAX)
        return false;
    if (stats->mean_remainder >= count || stats->hitches > count)
        return false;
    if (stats->jitter_variance_remainder >= (uint64_t)count * (uint64_t)count)
        return false;
    if (stats->jitter_stddev_us != stats->jitter_stddev_milli_us / 1000)
        return false;
    return stats->min_us <= stats->p50_us &&
           stats->p50_us <= stats->p95_us &&
           stats->p95_us <= stats->p99_us &&
           stats->p99_us <= stats->max_us;
}

bool zpb_run_valid(const struct zpb_run *run)
{
    if (!run || !zpb_stored_name_ok(run->profile) ||
        !zpb_stored_name_ok(run->scenario) || !run->budget_us)
        return false;
    if (!run->frames || !run->frame_count ||
        run->frame_count > run->frame_capacity ||
        run->frame_count > UINT32_MAX)
        return false;
    return stats_valid(&run->cpu, run->frame_count) &&
           stats_valid(&run->gpu, run->frame_count) &&
           stats_valid(&run->frame, run->frame_count);
}

static bool scenario_ok(const struct zpb_scenario *scenario)
{
    return scenario && zpb_stored_name_ok(scenario->name) &&
           scenario->ticks && scenario->tick_count;
}

static bool storage_ok(const struct zpb_storage *storage, size_t count)
{
    return storage && storage->frames && storage->scratch &&
           storage->frame_capacity >= count &&
           storage->scratch_capacity >= 2 * count;
}

static bool sizes_ok(size_t count)
{
    if (count > UINT32_MAX || count > SIZE_MAX / 2)
        return false;
    return count <= SIZE_MAX / sizeof(struct zpb_tick) &&
           count <= SIZE_MAX / sizeof(struct zpb_frame) &&
           2 * count <= SIZE_MAX / sizeof(uint64_t);
}

static bool avoids_inputs(const void *buffer, size_t bytes,
                          const struct zpb_scenario *scenario,
                          const struct zpb_profile *profile,
                          const struct zpb_storage *storage)
{
    return !zpb_overlap(buffer, bytes, scenario, sizeof *scenario) &&
           !zpb_overlap(buffer, bytes, profile, sizeof *profile) &&
           !zpb_overlap(buffer, bytes, storage, sizeof *storage) &&
           !zpb_overlap(buffer, bytes, scenario->ticks,
                        scenario->tick_count * sizeof *scenario->ticks);
}

static bool ranges_ok(const struct zpb_scenario *scenario,
                      const struct zpb_profile *profile,
                      const struct zpb_storage *storage,
                      const struct zpb_run *out)
{
    if (storage->frame_capacity > SIZE_MAX / sizeof *storage->frames ||
        storage->scratch_capacity > SIZE_MAX / sizeof *storage->scratch)
        return false;
    size_t frame_bytes = storage->frame_capacity * sizeof *storage->frames;
    size_t scratch_bytes = storage->scratch_capacity * sizeof *storage->scratch;
    return avoids_inputs(out, sizeof *out, scenario, profile, storage) &&
           avoids_inputs(storage->frames, frame_bytes, scenario, profile, storage) &&
           avoids_inputs(storage->scratch, scratch_bytes, scenario, profile, storage) &&
           !zpb_overlap(out, sizeof *out, storage->frames, frame_bytes) &&
           !zpb_overlap(out, sizeof *out, storage->scratch, scratch_bytes) &&
           !zpb_overlap(storage->frames, frame_bytes, storage->scratch, scratch_bytes);
}

static bool add_total(uint64_t *total, uint32_t value)
{
    if (value > UINT64_MAX - *total)
        return false;
    *total += value;
    return true;
}

static bool convert_ticks(const struct zpb_scenario *scenario,
                          struct zpb_run *result)
{
    for (size_t i = 0; i < scenario->tick_count; ++i) {
        const struct zpb_tick *tick = &scenario->ticks[i];
        struct zpb_frame *frame = &result->frames[i];
        if (!zplaybench_duration_us(tick->cpu_us, &frame->cpu_us) ||
            !zplaybench_duration_us(tick->gpu_us, &frame->gpu_us))
            return false;
        frame->tick = (uint32_t)i;
        frame->command = tick->command;
        frame->streaming_stalls = tick->streaming_stalls;
        frame->physics_substeps = tick->physics_substeps;
        frame->vram_bytes = tick->vram_bytes;
        frame->ram_bytes = tick->ram_bytes;
        frame->frame_us = frame->cpu_us > frame->gpu_us ? frame->cpu_us
                                                        : frame->gpu_us;
        if (frame->vram_bytes > result->max_vram_bytes)
            result->max_vram_bytes = frame->vram_bytes;
        if (frame->ram_bytes > result->max_ram_bytes)
            result->max_ram_bytes = frame->ram_bytes;
        if (!add_total(&result->streaming_stalls, tick->streaming_stalls) ||
            !add_total(&result->physics_substeps, tick->physics_substeps))
            return false;
    }
    return true;
}

static bool summarize_one(const struct zpb_run *result, unsigned metric,
                          uint64_t *scratch, struct zpb_stats *out)
{
    size_t count = result->frame_count;
    for (size_t i = 0; i < count; ++i) {
        const struct zpb_frame *frame = &result->frames[i];
        scratch[i] = metric == 0 ? frame->cpu_us
                    : metric == 1 ? frame->gpu_us : frame->frame_us;
    }
    return zplaybench_stats(scratch, count, result->budget_us, scratch + count,
                            count, out);
}

static bool summarize(struct zpb_run *result, uint64_t *scratch)
{
    return summarize_one(result, 0, scratch, &result->cpu) &&
           summarize_one(result, 1, scratch, &result->gpu) &&
           summarize_one(result, 2, scratch, &result->frame);
}

static bool states(struct zpb_run *result, void *world, zplaybench_step_fn step)
{
    uint64_t chain = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < result->frame_count; ++i) {
        struct zpb_frame *frame = &result->frames[i];
        uint64_t state = 0;
        if (!step(world, frame->tick, frame->command, &state))
            return false;
        chain = zpb_hash_u64(chain, frame->tick);
        chain = zpb_hash_u64(chain, state);
        frame->state_digest = chain;
    }
    result->state_digest = chain;
    return true;
}

static bool run_config_ok(const struct zpb_scenario *scenario,
                          const struct zpb_profile *profile,
                          zplaybench_step_fn step, const struct zpb_run *out)
{
    return scenario_ok(scenario) && profile && out && step &&
           zpb_stored_name_ok(profile->name) && profile->budget_us;
}

bool zplaybench_run(const struct zpb_scenario *scenario,
                    const struct zpb_profile *profile,
                    const struct zpb_storage *storage, void *world,
                    zplaybench_step_fn step, struct zpb_run *out)
{
    if (!run_config_ok(scenario, profile, step, out))
        return false;
    size_t count = scenario->tick_count;
    if (!sizes_ok(count) || !storage_ok(storage, count) ||
        !ranges_ok(scenario, profile, storage, out))
        return false;
    struct zpb_run result = {
        .budget_us = profile->budget_us,
        .frames = storage->frames,
        .frame_count = count,
        .frame_capacity = storage->frame_capacity
    };
    if (!zpb_name_copy(result.profile, profile->name) ||
        !zpb_name_copy(result.scenario, scenario->name) ||
        !convert_ticks(scenario, &result) ||
        !summarize(&result, storage->scratch) || !states(&result, world, step))
        return false;
    result.report_digest = zplaybench_report_digest(&result);
    *out = result;
    return true;
}

static uint64_t hash_stats(uint64_t hash, const struct zpb_stats *stats)
{
    const uint64_t values[] = {
        stats->count, stats->min_us, stats->mean_us, stats->mean_remainder,
        stats->p50_us, stats->p95_us, stats->p99_us, stats->max_us,
        stats->jitter_variance_us2, stats->jitter_variance_remainder,
        stats->jitter_stddev_us, stats->jitter_stddev_milli_us, stats->hitches
    };
    for (size_t i = 0; i < sizeof values / sizeof values[0]; ++i)
        hash = zpb_hash_u64(hash, values[i]);
    return hash;
}

static uint64_t hash_frame(uint64_t hash, const struct zpb_frame *frame)
{
    const uint64_t values[] = {
        frame->tick, frame->streaming_stalls, frame->physics_substeps,
        (uint32_t)frame->command, frame->cpu_us, frame->gpu_us, frame->frame_us,
        frame->vram_bytes, frame->ram_bytes, frame->state_digest
    };
    for (size_t i = 0; i < sizeof values / sizeof values[0]; ++i)
        hash = zpb_hash_u64(hash, values[i]);
    return hash;
}

uint64_t zplaybench_report_digest(const struct zpb_run *report)
{
    if (!zpb_run_valid(report))
        return 0;
    static const char domain[] = "zplaybench-report-v1";
    uint64_t hash = zpb_hash_bytes(UINT64_C(14695981039346656037), domain,
                                   sizeof domain - 1);
    hash = zpb_hash_name(hash, report->profile);
    hash = zpb_hash_name(hash, report->scenario);
    hash = zpb_hash_u64(hash, report->budget_us);
    hash = zpb_hash_u64(hash, report->frame_count);
    hash = hash_stats(hash, &report->cpu);
    hash = hash_stats(hash, &report->gpu);
    hash = hash_stats(hash, &report->frame);
    hash = zpb_hash_u64(hash, report->max_vram_bytes);
    hash = zpb_hash_u64(hash, report->max_ram_bytes);
    hash = zpb_hash_u64(hash, report->streaming_stalls);
    hash = zpb_hash_u64(hash, report->physics_substeps);
    hash = zpb_hash_u64(hash, report->state_digest);
    for (size_t i = 0; i < report->frame_count; ++i)
        hash = hash_frame(hash, &report->frames[i]);
    return hash;
}
