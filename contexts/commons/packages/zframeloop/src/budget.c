/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

uint64_t zfl_sat_add(uint64_t a, uint64_t b)
{
    return UINT64_MAX - a < b ? UINT64_MAX : a + b;
}

uint64_t zfl_sat_mul(uint64_t a, uint64_t b)
{
    return a && b > UINT64_MAX / a ? UINT64_MAX : a * b;
}

static void alert(struct zframeloop *loop, enum zframeloop_stage stage,
                  enum zframeloop_alert kind, uint64_t observed,
                  uint64_t threshold)
{
    if (loop->config.alert)
        loop->config.alert(loop->config.user, stage, kind, observed, threshold);
}

void zfl_account_stage(struct zframeloop *loop, enum zframeloop_stage stage,
                       const struct zframeloop_measurement *measurement)
{
    struct zframeloop_stage_stats *stats = &loop->stages[stage];
    struct zframeloop_budget budget = loop->config.stage_budget[stage];
    uint64_t cpu = measurement->cpu_us;
    uint64_t gpu = measurement->gpu_us;
    stats->calls = zfl_sat_add(stats->calls, 1);
    stats->cpu_us = zfl_sat_add(stats->cpu_us, cpu);
    stats->gpu_us = zfl_sat_add(stats->gpu_us, gpu);
    stats->last_cpu_us = cpu;
    stats->last_gpu_us = gpu;
    loop->last_frame.cpu_us = zfl_sat_add(loop->last_frame.cpu_us, cpu);
    loop->last_frame.gpu_us = zfl_sat_add(loop->last_frame.gpu_us, gpu);
    loop->last_frame.stage_calls++;
    if (budget.cpu_us && cpu > budget.cpu_us) {
        stats->cpu_overruns = zfl_sat_add(stats->cpu_overruns, 1);
        alert(loop, stage, ZFRAMELOOP_ALERT_STAGE_CPU, cpu, budget.cpu_us);
    }
    if (budget.gpu_us && gpu > budget.gpu_us) {
        stats->gpu_overruns = zfl_sat_add(stats->gpu_overruns, 1);
        alert(loop, stage, ZFRAMELOOP_ALERT_STAGE_GPU, gpu, budget.gpu_us);
    }
}

static uint64_t percentile95(const uint64_t *history, uint32_t count)
{
    uint64_t sorted[ZFRAMELOOP_HISTORY_CAP];
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t value = history[i];
        uint32_t at = i;
        while (at && sorted[at - 1] > value) {
            sorted[at] = sorted[at - 1];
            --at;
        }
        sorted[at] = value;
    }
    return sorted[(95u * count + 99u) / 100u - 1u];
}

static uint64_t recovery_limit(uint64_t budget, uint32_t permille)
{
    return (budget / 1000u) * permille +
           ((budget % 1000u) * permille) / 1000u;
}

static void reset_window(struct zframeloop *loop)
{
    loop->history_count = 0;
    loop->history_next = 0;
    loop->overrun_streak = 0;
    loop->recovery_streak = 0;
}

static void change_tier(struct zframeloop *loop, int direction)
{
    uint32_t old_tier = loop->quality_tier;
    enum zframeloop_alert kind;
    if (direction < 0) {
        --loop->quality_tier;
        kind = ZFRAMELOOP_ALERT_QUALITY_DOWN;
    } else {
        ++loop->quality_tier;
        kind = ZFRAMELOOP_ALERT_QUALITY_UP;
    }
    alert(loop, ZFRAMELOOP_STAGE_NONE, kind, loop->quality_tier, old_tier);
    reset_window(loop);
}

static void update_streaks(struct zframeloop *loop, bool over, bool healthy)
{
    if (over) {
        loop->recovery_streak = 0;
        if (loop->overrun_streak < UINT32_MAX)
            ++loop->overrun_streak;
        if (loop->quality_tier > loop->config.min_tier &&
            loop->overrun_streak >= loop->config.down_after)
            change_tier(loop, -1);
        return;
    }
    loop->overrun_streak = 0;
    if (!healthy || (!loop->config.frame_cpu_budget_us &&
                     !loop->config.frame_gpu_budget_us)) {
        loop->recovery_streak = 0;
        return;
    }
    if (loop->recovery_streak < UINT32_MAX)
        ++loop->recovery_streak;
    if (loop->quality_tier < loop->config.max_tier &&
        loop->recovery_streak >= loop->config.up_after)
        change_tier(loop, 1);
}

void zfl_governor(struct zframeloop *loop)
{
    uint32_t at = loop->history_next;
    loop->cpu_history[at] = loop->last_frame.cpu_us;
    loop->gpu_history[at] = loop->last_frame.gpu_us;
    loop->history_next = (at + 1u) % loop->config.history_size;
    if (loop->history_count < loop->config.history_size)
        ++loop->history_count;
    if (loop->history_count < loop->config.history_size)
        return;
    loop->p95_cpu_us = percentile95(loop->cpu_history, loop->history_count);
    loop->p95_gpu_us = percentile95(loop->gpu_history, loop->history_count);
    uint64_t cpu_budget = loop->config.frame_cpu_budget_us;
    uint64_t gpu_budget = loop->config.frame_gpu_budget_us;
    bool cpu_over = cpu_budget && loop->p95_cpu_us > cpu_budget;
    bool gpu_over = gpu_budget && loop->p95_gpu_us > gpu_budget;
    if (cpu_over)
        alert(loop, ZFRAMELOOP_STAGE_NONE, ZFRAMELOOP_ALERT_FRAME_CPU_P95,
              loop->p95_cpu_us, cpu_budget);
    if (gpu_over)
        alert(loop, ZFRAMELOOP_STAGE_NONE, ZFRAMELOOP_ALERT_FRAME_GPU_P95,
              loop->p95_gpu_us, gpu_budget);
    bool cpu_healthy = !cpu_budget ||
        loop->p95_cpu_us <= recovery_limit(cpu_budget,
                                           loop->config.recovery_permille);
    bool gpu_healthy = !gpu_budget ||
        loop->p95_gpu_us <= recovery_limit(gpu_budget,
                                           loop->config.recovery_permille);
    update_streaks(loop, cpu_over || gpu_over, cpu_healthy && gpu_healthy);
}
