/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpb_internal.h"

#include <math.h>
#include <string.h>

static bool finite_num(double value)
{
    return isfinite(value);
}

static bool duration_ok(double value)
{
    uint64_t ignored = 0;
    return zplaybench_duration_us(value, &ignored);
}

static bool sample_ok(const struct zpb_ow_sample *sample)
{
    if (!duration_ok(sample->uncapped_cpu_us) ||
        !duration_ok(sample->uncapped_gpu_us) ||
        !duration_ok(sample->paced_frame_us))
        return false;
    if (!finite_num(sample->pos_x_m) || !finite_num(sample->pos_y_m) ||
        !finite_num(sample->pos_z_m) || !finite_num(sample->dt_s) ||
        sample->dt_s < 0.0)
        return false;
    return sample->visible_instances <= sample->resident_instances &&
           sample->resident_instances <= sample->authored_instances;
}

static bool each_sample_ok(const struct zpb_ow_sample *samples, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (!sample_ok(&samples[i]))
            return false;
    return true;
}

static bool targets_finite(const struct zpb_ow_targets *targets)
{
    return finite_num(targets->max_stationary_fraction) &&
           finite_num(targets->stationary_speed_eps_mps) &&
           finite_num(targets->min_travel_distance_m) &&
           finite_num(targets->world_extent_m) &&
           finite_num(targets->min_dt_s) && finite_num(targets->max_dt_s);
}

static bool targets_ranges(const struct zpb_ow_targets *targets)
{
    if (targets->max_stationary_fraction < 0.0 ||
        targets->max_stationary_fraction > 1.0)
        return false;
    if (targets->stationary_speed_eps_mps < 0.0 ||
        targets->min_travel_distance_m < 0.0)
        return false;
    if (targets->world_extent_m < 0.0 || targets->min_dt_s < 0.0)
        return false;
    return targets->max_dt_s >= targets->min_dt_s;
}

static bool pointers_ok(const struct zpb_ow_sample *samples, size_t count,
                        const struct zpb_ow_targets *targets,
                        const struct zpb_ow_storage *storage)
{
    if (!samples || !count || count > UINT32_MAX || !targets)
        return false;
    if (!storage || !storage->scratch || count > SIZE_MAX / 2)
        return false;
    return storage->scratch_capacity >= count * 2;
}

static bool separated(const struct zpb_ow_sample *samples, size_t count,
                      const struct zpb_ow_targets *targets,
                      const struct zpb_ow_storage *storage,
                      const struct zpb_ow_report *out)
{
    if (count > SIZE_MAX / sizeof *samples)
        return false;
    if (storage->scratch_capacity > SIZE_MAX / sizeof(uint64_t))
        return false;
    size_t sample_bytes = count * sizeof *samples;
    size_t scratch_bytes = storage->scratch_capacity * sizeof(uint64_t);
    if (zpb_overlap(out, sizeof *out, samples, sample_bytes))
        return false;
    if (zpb_overlap(out, sizeof *out, targets, sizeof *targets))
        return false;
    if (zpb_overlap(out, sizeof *out, storage->scratch, scratch_bytes))
        return false;
    if (zpb_overlap(targets, sizeof *targets, storage->scratch, scratch_bytes))
        return false;
    return !zpb_overlap(samples, sample_bytes, storage->scratch, scratch_bytes);
}

static bool inputs_ok(const struct zpb_ow_sample *samples, size_t count,
                      const struct zpb_ow_targets *targets,
                      const struct zpb_ow_storage *storage,
                      const struct zpb_ow_report *out)
{
    if (!pointers_ok(samples, count, targets, storage))
        return false;
    if (!targets_finite(targets) || !targets_ranges(targets))
        return false;
    if (!each_sample_ok(samples, count))
        return false;
    return separated(samples, count, targets, storage, out);
}

static bool region_hits(const void *out, size_t out_n, const void *ptr,
                        size_t bytes)
{
    return ptr && bytes && zpb_overlap(out, out_n, ptr, bytes);
}

static bool safe_to_zero(const struct zpb_ow_report *out,
                         const struct zpb_ow_sample *samples, size_t count,
                         const struct zpb_ow_targets *targets,
                         const struct zpb_ow_storage *storage)
{
    size_t sample_bytes = 0;
    if (samples && count && count <= SIZE_MAX / sizeof *samples)
        sample_bytes = count * sizeof *samples;
    if (region_hits(out, sizeof *out, samples, sample_bytes))
        return false;
    if (region_hits(out, sizeof *out, targets, targets ? sizeof *targets : 0))
        return false;
    if (!storage || !storage->scratch)
        return true;
    if (storage->scratch_capacity > SIZE_MAX / sizeof(uint64_t))
        return false;
    size_t scratch_bytes = storage->scratch_capacity * sizeof(uint64_t);
    return !region_hits(out, sizeof *out, storage->scratch, scratch_bytes);
}

static bool reject(struct zpb_ow_report *out, const struct zpb_ow_sample *samples,
                   size_t count, const struct zpb_ow_targets *targets,
                   const struct zpb_ow_storage *storage)
{
    if (safe_to_zero(out, samples, count, targets, storage))
        memset(out, 0, sizeof *out);
    return false;
}

static uint64_t hash_f64(uint64_t hash, double value)
{
    uint64_t bits = 0;
    memcpy(&bits, &value, sizeof bits);
    return zpb_hash_u64(hash, bits);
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

static uint64_t hash_sample(uint64_t hash, const struct zpb_ow_sample *sample)
{
    hash = hash_f64(hash, sample->uncapped_cpu_us);
    hash = hash_f64(hash, sample->uncapped_gpu_us);
    hash = hash_f64(hash, sample->paced_frame_us);
    hash = hash_f64(hash, sample->pos_x_m);
    hash = hash_f64(hash, sample->pos_y_m);
    hash = hash_f64(hash, sample->pos_z_m);
    hash = hash_f64(hash, sample->dt_s);
    hash = zpb_hash_u64(hash, sample->ram_bytes);
    hash = zpb_hash_u64(hash, sample->vram_bytes);
    hash = zpb_hash_u64(hash, sample->streaming_stalls);
    hash = zpb_hash_u64(hash, sample->missing_collision_tiles);
    hash = zpb_hash_u64(hash, sample->authored_instances);
    hash = zpb_hash_u64(hash, sample->resident_instances);
    return zpb_hash_u64(hash, sample->visible_instances);
}

static bool quant_um(double meters, int64_t *out)
{
    if (!finite_num(meters))
        return false;
    double scaled = meters * 1000000.0;
    if (scaled > 9223372036854774784.0 || scaled < -9223372036854774784.0)
        return false;
    *out = scaled >= 0.0 ? (int64_t)(scaled + 0.5) : (int64_t)(scaled - 0.5);
    return true;
}

static bool hash_length(uint64_t *hash, double meters)
{
    int64_t units = 0;
    if (!quant_um(meters, &units))
        return false;
    *hash = zpb_hash_u64(*hash, (uint64_t)units);
    return true;
}

static bool digest_body(const struct zpb_ow_sample *samples, size_t count,
                        const struct zpb_ow_report *report, uint64_t *hash)
{
    static const char domain[] = "zplaybench-openworld-v1";
    *hash = zpb_hash_bytes(UINT64_C(14695981039346656037), domain,
                           sizeof domain - 1);
    *hash = zpb_hash_u64(*hash, count);
    for (size_t i = 0; i < count; ++i)
        *hash = hash_sample(*hash, &samples[i]);
    *hash = hash_stats(*hash, &report->uncapped_cpu);
    *hash = hash_stats(*hash, &report->uncapped_gpu);
    *hash = hash_stats(*hash, &report->uncapped_frame);
    *hash = hash_stats(*hash, &report->paced_frame);
    if (!hash_length(hash, report->total_travel_m) ||
        !hash_length(hash, report->span_x_m) ||
        !hash_length(hash, report->span_z_m))
        return false;
    *hash = zpb_hash_u64(*hash, report->stationary_ticks);
    *hash = hash_f64(*hash, report->stationary_fraction);
    *hash = zpb_hash_u64(*hash, report->peak_ram_bytes);
    *hash = zpb_hash_u64(*hash, report->peak_vram_bytes);
    *hash = zpb_hash_u64(*hash, report->streaming_stalls);
    *hash = zpb_hash_u64(*hash, report->missing_collision_tiles);
    *hash = zpb_hash_u64(*hash, report->peak_authored_instances);
    *hash = zpb_hash_u64(*hash, report->peak_resident_instances);
    *hash = zpb_hash_u64(*hash, report->peak_visible_instances);
    *hash = zpb_hash_u64(*hash, report->fail_flags);
    *hash = zpb_hash_u64(*hash, report->passed ? UINT64_C(1) : UINT64_C(0));
    return true;
}

static bool build_report(const struct zpb_ow_sample *samples, size_t count,
                         const struct zpb_ow_targets *targets, uint64_t *scratch,
                         struct zpb_ow_report *out)
{
    if (!zpb_ow_measure(samples, count, targets, scratch, out))
        return false;
    return digest_body(samples, count, out, &out->digest);
}

bool zplaybench_ow_targets_1080p60(struct zpb_ow_targets *out)
{
    if (!out)
        return false;
    *out = (struct zpb_ow_targets){
        .p95_max_us = 16700,
        .p99_max_us = 25000,
        .max_streaming_stalls = 0,
        .max_missing_collision_tiles = 0,
        .max_stationary_fraction = 0.25,
        .stationary_speed_eps_mps = 0.25,
        .min_travel_distance_m = 1000.0,
        .world_extent_m = 16000.0,
        .max_ram_bytes = UINT64_C(16) << 30,
        .max_vram_bytes = UINT64_C(8) << 30,
        .min_dt_s = 1.0 / 120.0,
        .max_dt_s = 1.0 / 20.0,
        .require_uncapped_distinct = true
    };
    return true;
}

bool zplaybench_ow_qualify(const struct zpb_ow_sample *samples, size_t count,
                           const struct zpb_ow_targets *targets,
                           const struct zpb_ow_storage *storage,
                           struct zpb_ow_report *out)
{
    if (!out)
        return false;
    if (!inputs_ok(samples, count, targets, storage, out))
        return reject(out, samples, count, targets, storage);
    struct zpb_ow_report result = {0};
    if (!build_report(samples, count, targets, storage->scratch, &result))
        return reject(out, samples, count, targets, storage);
    *out = result;
    return true;
}
