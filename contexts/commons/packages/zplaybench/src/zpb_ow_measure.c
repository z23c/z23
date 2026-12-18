/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpb_internal.h"

#include <math.h>

static bool metric_us(const struct zpb_ow_sample *sample, unsigned which,
                      uint64_t *out)
{
    uint64_t cpu = 0;
    uint64_t gpu = 0;
    if (!zplaybench_duration_us(sample->uncapped_cpu_us, &cpu) ||
        !zplaybench_duration_us(sample->uncapped_gpu_us, &gpu))
        return false;
    if (which == 0) {
        *out = cpu;
        return true;
    }
    if (which == 1) {
        *out = gpu;
        return true;
    }
    if (which == 2) {
        *out = cpu > gpu ? cpu : gpu;
        return true;
    }
    return zplaybench_duration_us(sample->paced_frame_us, out);
}

static bool fill_metric(const struct zpb_ow_sample *samples, size_t count,
                        unsigned which, uint64_t budget, uint64_t *scratch,
                        struct zpb_stats *out)
{
    for (size_t i = 0; i < count; ++i)
        if (!metric_us(&samples[i], which, &scratch[i]))
            return false;
    return zplaybench_stats(scratch, count, budget, scratch + count, count, out);
}

static bool fill_stats(const struct zpb_ow_sample *samples, size_t count,
                       const struct zpb_ow_targets *targets, uint64_t *scratch,
                       struct zpb_ow_report *out)
{
    uint64_t budget = targets->p95_max_us;
    if (!fill_metric(samples, count, 0, budget, scratch, &out->uncapped_cpu))
        return false;
    if (!fill_metric(samples, count, 1, budget, scratch, &out->uncapped_gpu))
        return false;
    if (!fill_metric(samples, count, 2, budget, scratch, &out->uncapped_frame))
        return false;
    return fill_metric(samples, count, 3, budget, scratch, &out->paced_frame);
}

struct zpb_ow_accum {
    double travel;
    uint64_t still;
    uint64_t stalls;
    uint64_t missing;
    uint64_t peak_ram;
    uint64_t peak_vram;
    uint64_t peak_authored;
    uint64_t peak_resident;
    uint64_t peak_visible;
    double min_x, max_x, min_z, max_z;
    bool dt_ok;
    bool inside;
};

static void note_memory(struct zpb_ow_accum *accum, const struct zpb_ow_sample *s)
{
    if (s->ram_bytes > accum->peak_ram)
        accum->peak_ram = s->ram_bytes;
    if (s->vram_bytes > accum->peak_vram)
        accum->peak_vram = s->vram_bytes;
    if (s->authored_instances > accum->peak_authored)
        accum->peak_authored = s->authored_instances;
    if (s->resident_instances > accum->peak_resident)
        accum->peak_resident = s->resident_instances;
    if (s->visible_instances > accum->peak_visible)
        accum->peak_visible = s->visible_instances;
}

static void note_limits(struct zpb_ow_accum *accum, const struct zpb_ow_sample *s,
                        const struct zpb_ow_targets *targets)
{
    note_memory(accum, s);
    accum->stalls += s->streaming_stalls;
    accum->missing += s->missing_collision_tiles;
    if (s->dt_s < targets->min_dt_s || s->dt_s > targets->max_dt_s)
        accum->dt_ok = false;
    if (s->pos_x_m < 0.0 || s->pos_x_m > targets->world_extent_m ||
        s->pos_z_m < 0.0 || s->pos_z_m > targets->world_extent_m)
        accum->inside = false;
}

static void note_span(struct zpb_ow_accum *accum, const struct zpb_ow_sample *s)
{
    if (s->pos_x_m < accum->min_x)
        accum->min_x = s->pos_x_m;
    if (s->pos_x_m > accum->max_x)
        accum->max_x = s->pos_x_m;
    if (s->pos_z_m < accum->min_z)
        accum->min_z = s->pos_z_m;
    if (s->pos_z_m > accum->max_z)
        accum->max_z = s->pos_z_m;
}

static double segment_len(const struct zpb_ow_sample *a,
                          const struct zpb_ow_sample *b)
{
    double dx = b->pos_x_m - a->pos_x_m;
    double dy = b->pos_y_m - a->pos_y_m;
    double dz = b->pos_z_m - a->pos_z_m;
    return sqrt(dx * dx + dy * dy + dz * dz);
}

static bool segment_still(const struct zpb_ow_sample *a,
                          const struct zpb_ow_sample *b, double eps)
{
    double dx = b->pos_x_m - a->pos_x_m;
    double dy = b->pos_y_m - a->pos_y_m;
    double dz = b->pos_z_m - a->pos_z_m;
    double dist2 = dx * dx + dy * dy + dz * dz;
    if (!(b->dt_s > 0.0))
        return dist2 == 0.0;
    double limit = eps * b->dt_s;
    return dist2 <= limit * limit;
}

static void scan_path(const struct zpb_ow_sample *samples, size_t count,
                      const struct zpb_ow_targets *targets,
                      struct zpb_ow_accum *accum)
{
    accum->min_x = accum->max_x = samples[0].pos_x_m;
    accum->min_z = accum->max_z = samples[0].pos_z_m;
    accum->still = 1;
    accum->dt_ok = true;
    accum->inside = true;
    note_limits(accum, &samples[0], targets);
    for (size_t i = 1; i < count; ++i) {
        note_limits(accum, &samples[i], targets);
        note_span(accum, &samples[i]);
        accum->travel += segment_len(&samples[i - 1], &samples[i]);
        if (segment_still(&samples[i - 1], &samples[i],
                          targets->stationary_speed_eps_mps))
            accum->still += 1;
    }
}

static bool spans_finite(const struct zpb_ow_accum *accum)
{
    double span_x = accum->max_x - accum->min_x;
    double span_z = accum->max_z - accum->min_z;
    return isfinite(span_x) && isfinite(span_z) && isfinite(accum->travel);
}

static uint32_t budget_flags(uint64_t p95, uint64_t p99,
                             const struct zpb_ow_targets *targets)
{
    uint32_t flags = 0;
    if (p95 > targets->p95_max_us)
        flags |= ZPB_OW_FAIL_P95;
    if (p99 > targets->p99_max_us)
        flags |= ZPB_OW_FAIL_P99;
    return flags;
}

static uint32_t time_flags(const struct zpb_ow_report *report,
                           const struct zpb_ow_targets *targets)
{
    uint32_t flags = budget_flags(report->paced_frame.p95_us,
                                  report->paced_frame.p99_us, targets);
    if (!targets->require_uncapped_distinct)
        return flags;
    return flags | budget_flags(report->uncapped_frame.p95_us,
                                report->uncapped_frame.p99_us, targets);
}

static uint32_t resource_flags(const struct zpb_ow_accum *accum,
                               const struct zpb_ow_targets *targets)
{
    uint32_t flags = 0;
    if (accum->stalls > targets->max_streaming_stalls)
        flags |= ZPB_OW_FAIL_STALLS;
    if (accum->missing > targets->max_missing_collision_tiles)
        flags |= ZPB_OW_FAIL_MISSING_COLLISION;
    if (accum->peak_ram > targets->max_ram_bytes)
        flags |= ZPB_OW_FAIL_RAM;
    if (accum->peak_vram > targets->max_vram_bytes)
        flags |= ZPB_OW_FAIL_VRAM;
    if (!accum->dt_ok)
        flags |= ZPB_OW_FAIL_TIMESTEP;
    return flags;
}

static uint32_t motion_flags(const struct zpb_ow_accum *accum, size_t count,
                             const struct zpb_ow_targets *targets)
{
    uint32_t flags = 0;
    double fraction = (double)accum->still / (double)count;
    if (fraction > targets->max_stationary_fraction)
        flags |= ZPB_OW_FAIL_STATIONARY;
    if (accum->travel < targets->min_travel_distance_m || !accum->inside)
        flags |= ZPB_OW_FAIL_TRAVEL;
    return flags;
}

static void publish(struct zpb_ow_report *out, const struct zpb_ow_accum *accum,
                    size_t count, uint32_t flags)
{
    out->total_travel_m = accum->travel;
    out->stationary_ticks = accum->still;
    out->stationary_fraction = (double)accum->still / (double)count;
    out->peak_ram_bytes = accum->peak_ram;
    out->peak_vram_bytes = accum->peak_vram;
    out->streaming_stalls = accum->stalls;
    out->missing_collision_tiles = accum->missing;
    out->peak_authored_instances = accum->peak_authored;
    out->peak_resident_instances = accum->peak_resident;
    out->peak_visible_instances = accum->peak_visible;
    out->span_x_m = accum->max_x - accum->min_x;
    out->span_z_m = accum->max_z - accum->min_z;
    out->fail_flags = flags;
    out->passed = flags == 0;
    out->sample_count = count;
}

bool zpb_ow_measure(const struct zpb_ow_sample *samples, size_t count,
                    const struct zpb_ow_targets *targets, uint64_t *scratch,
                    struct zpb_ow_report *out)
{
    struct zpb_ow_accum accum = {0};
    if (!fill_stats(samples, count, targets, scratch, out))
        return false;
    scan_path(samples, count, targets, &accum);
    if (!spans_finite(&accum))
        return false;
    uint32_t flags = time_flags(out, targets) | resource_flags(&accum, targets) |
                     motion_flags(&accum, count, targets);
    publish(out, &accum, count, flags);
    return true;
}
