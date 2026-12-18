/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

enum {
    ZGO_SCALE_CUT = 32, ZGO_SCALE_RAISE = 16,
    ZGO_QUALITY_CUT = 64, ZGO_QUALITY_RAISE = 32, ZGO_LOD_STEP = 128
};

static bool time_valid(double us)
{
    return us >= 0.0 && us <= UINT32_MAX;
}

static uint64_t to_ns(double us)
{
    /* Store the nearest integer nanosecond. */
    double ns = us * 1000.0;
    uint64_t whole_ns = (uint64_t)ns;
    return whole_ns + (ns - (double)whole_ns >= 0.5);
}

static bool unit_range(double value, double low, double high)
{
    return value >= low && value <= high;
}

static bool governor_limits_valid(const struct zgo_governor *g)
{
    return g->target_ns > 0 && g->target_ns <= ZGO_MAX_TIME_NS &&
           g->vram_budget_bytes > 0 && g->min_scale_units > 0 &&
           g->min_scale_units <= ZGO_SCALE_UNITS &&
           g->quality_headroom_frames < ZGO_RECOVERY_FRAMES &&
           g->memory_headroom_frames < ZGO_RECOVERY_FRAMES &&
           g->cpu_ewma_ns <= ZGO_MAX_TIME_NS && g->gpu_ewma_ns <= ZGO_MAX_TIME_NS;
}

bool zgo_governor_valid(const struct zgo_governor *g)
{
    return governor_limits_valid(g) &&
           unit_range(g->render_scale, (double)g->min_scale_units / ZGO_SCALE_UNITS, 1.0) &&
           unit_range(g->shadow_budget_scale, 0.25, 1.0) &&
           unit_range(g->gi_budget_scale, 0.25, 1.0) &&
           unit_range(g->lod_bias, 0, 2.0) && g->tex_mip_bias <= 3 &&
           (unsigned)g->bottleneck <= ZGO_BOTTLENECK_VRAM;
}

enum zcontract_err zgo_governor_init(struct zgo_governor *governor,
                                   const struct zgo_governor_cfg *cfg)
{
    if (!zgo_disjoint(governor, sizeof *governor, cfg, sizeof *cfg) ||
        !time_valid(cfg->target_frame_us) || cfg->vram_budget_bytes == 0 ||
        !(cfg->min_scale > 0.0 && cfg->min_scale <= 1.0))
        return ZCONTRACT_INVALID_ARG;

    uint64_t target_ns = to_ns(cfg->target_frame_us);
    if (!target_ns)
        return ZCONTRACT_INVALID_ARG;

    double minimum = cfg->min_scale * ZGO_SCALE_UNITS;
    uint32_t units = (uint32_t)minimum;
    struct zgo_governor next = {
        .render_scale = 1.0, .shadow_budget_scale = 1.0, .gi_budget_scale = 1.0,
        .target_ns = target_ns, .vram_budget_bytes = cfg->vram_budget_bytes,
        .min_scale_units = units + (minimum > units)
    };
    *governor = next;
    return ZCONTRACT_OK;
}

static uint64_t percent_of(uint64_t value, unsigned percent)
{
    return value / 100 * percent + (value % 100) * percent / 100;
}

static bool update_memory(struct zgo_governor *g, uint64_t used)
{
    if (used > percent_of(g->vram_budget_bytes, 90)) {
        g->memory_headroom_frames = 0;
        if (g->tex_mip_bias < 3)
            ++g->tex_mip_bias;
        return true;
    }

    if (used > percent_of(g->vram_budget_bytes, 85) || g->tex_mip_bias == 0) {
        g->memory_headroom_frames = 0;
    } else if (++g->memory_headroom_frames == ZGO_RECOVERY_FRAMES) {
        g->memory_headroom_frames = 0;
        --g->tex_mip_bias;
    }
    return false;
}

static double move_quality(double value, int units, double lo, double hi)
{
    double next = value + (double)units / ZGO_SCALE_UNITS;
    if (next < lo)
        return lo;
    if (next > hi)
        return hi;
    return next;
}

static void reduce_gpu_quality(struct zgo_governor *g)
{
    double min_scale = (double)g->min_scale_units / ZGO_SCALE_UNITS;
    g->render_scale = move_quality(g->render_scale, -ZGO_SCALE_CUT, min_scale, 1.0);
    g->shadow_budget_scale = move_quality(g->shadow_budget_scale, -ZGO_QUALITY_CUT, 0.25, 1.0);
    g->gi_budget_scale = move_quality(g->gi_budget_scale, -ZGO_QUALITY_CUT, 0.25, 1.0);
}

static void restore_quality(struct zgo_governor *g)
{
    /* Bound a single resolution increase to 1/16 of current scale, rounded up. */
    unsigned scale = (unsigned)(g->render_scale * ZGO_SCALE_UNITS);
    int max_raise = (int)((scale + 15) / 16);
    int raise = max_raise < ZGO_SCALE_RAISE ? max_raise : ZGO_SCALE_RAISE;
    g->render_scale = move_quality(g->render_scale, raise, 0.0, 1.0);
    g->shadow_budget_scale = move_quality(g->shadow_budget_scale, ZGO_QUALITY_RAISE, 0.25, 1.0);
    g->gi_budget_scale = move_quality(g->gi_budget_scale, ZGO_QUALITY_RAISE, 0.25, 1.0);
    g->lod_bias = move_quality(g->lod_bias, -ZGO_LOD_STEP, 0.0, 2.0);
}

static uint64_t ewma(uint64_t old, uint64_t sample, bool started)
{
    if (!started)
        return sample;
    /* Round the step toward the sample so an integer plateau can converge. */
    if (sample >= old)
        return old + (sample - old + 7) / 8;
    return old - (old - sample + 7) / 8;
}

static enum zgo_bottleneck timing_pressure(uint64_t target, uint64_t cpu, uint64_t gpu)
{
    if (cpu <= target && gpu <= target)
        return ZGO_BOTTLENECK_BALANCED;
    return gpu >= cpu ? ZGO_BOTTLENECK_GPU : ZGO_BOTTLENECK_CPU;
}

static bool timing_headroom(const struct zgo_governor *g, uint64_t cpu, uint64_t gpu)
{
    uint64_t headroom = percent_of(g->target_ns, 85);
    return cpu <= headroom && gpu <= headroom &&
           g->cpu_ewma_ns <= headroom && g->gpu_ewma_ns <= headroom;
}

static void update_quality(struct zgo_governor *g, uint64_t cpu, uint64_t gpu, bool memory)
{
    enum zgo_bottleneck timing = timing_pressure(g->target_ns, cpu, gpu);
    if (timing == ZGO_BOTTLENECK_GPU)
        reduce_gpu_quality(g);
    if (timing == ZGO_BOTTLENECK_CPU)
        g->lod_bias = move_quality(g->lod_bias, ZGO_LOD_STEP, 0.0, 2.0);

    if (!timing_headroom(g, cpu, gpu)) {
        g->quality_headroom_frames = 0;
    } else if (++g->quality_headroom_frames == ZGO_RECOVERY_FRAMES) {
        g->quality_headroom_frames = 0;
        restore_quality(g);
    }
    if (timing == ZGO_BOTTLENECK_BALANCED)
        timing = timing_pressure(g->target_ns, g->cpu_ewma_ns, g->gpu_ewma_ns);
    g->bottleneck = memory ? ZGO_BOTTLENECK_VRAM : timing;
}

enum zcontract_err zgo_governor_step(struct zgo_governor *governor,
                                   const struct zgo_frame_sample *sample)
{
    if (!zgo_disjoint(governor, sizeof *governor, sample, sizeof *sample) ||
        !zgo_governor_valid(governor) || !time_valid(sample->cpu_us) ||
        !time_valid(sample->gpu_us))
        return ZCONTRACT_INVALID_ARG;

    struct zgo_governor next = *governor;
    uint64_t cpu = to_ns(sample->cpu_us), gpu = to_ns(sample->gpu_us);
    next.cpu_ewma_ns = ewma(next.cpu_ewma_ns, cpu, next.sampled);
    next.gpu_ewma_ns = ewma(next.gpu_ewma_ns, gpu, next.sampled);
    next.sampled = true;
    bool memory = update_memory(&next, sample->vram_used_bytes);
    update_quality(&next, cpu, gpu, memory);
    *governor = next;
    return ZCONTRACT_OK;
}
