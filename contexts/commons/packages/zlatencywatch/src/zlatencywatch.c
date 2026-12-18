/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zlatencywatch/zlatencywatch.h"

#include <string.h>

/* Internal entry point implemented by zlw_cards.c. */
bool zlw_update_stage_cards(struct zlw_watch *watch, enum zlw_stage stage,
                            uint64_t value, uint64_t current, uint64_t baseline,
                            bool baseline_ready);
void zlw_update_frame_cards(struct zlw_watch *watch, const struct zlw_sample *sample,
                             uint64_t current, uint64_t baseline);

bool zlw_init(struct zlw_watch *watch, struct zlw_config config)
{
    if (!watch || !config.min_samples || config.window > ZLW_WINDOW_MAX ||
        config.min_samples > config.window || !config.recovery_samples)
        return false;
    *watch = (struct zlw_watch){0};
    watch->config = config;
    return true;
}

static size_t lower_bound(const uint64_t *values, size_t count, uint64_t value)
{
    size_t first = 0;
    while (first < count) {
        size_t middle = first + (count - first) / 2;
        if (values[middle] < value)
            first = middle + 1;
        else
            count = middle;
    }
    return first;
}

static void window_add(struct zlw_window *window, size_t limit, uint64_t value)
{
    size_t count = window->count;
    if (count == limit) {
        size_t old = lower_bound(window->sorted, count, window->ring[window->next]);
        --count;
        memmove(window->sorted + old, window->sorted + old + 1,
                (count - old) * sizeof value);
    }
    size_t pos = lower_bound(window->sorted, count, value);
    memmove(window->sorted + pos + 1, window->sorted + pos,
            (count - pos) * sizeof value);
    window->sorted[pos] = value;
    window->ring[window->next] = value;
    window->next = (uint16_t)((window->next + 1u) % limit);
    window->count = (uint16_t)(count + 1);
}

static uint64_t percentile(const struct zlw_window *window, unsigned percent)
{
    if (!window->count)
        return 0;
    size_t rank = (window->count * percent + 99u) / 100u;
    return window->sorted[rank - 1];
}

static struct zlw_stats window_stats(const struct zlw_window *window)
{
    uint16_t count = window->count;
    struct zlw_stats stats = {.count = count};
    if (!count)
        return stats;
    stats.p50_us = percentile(window, 50);
    stats.p95_us = percentile(window, 95);
    stats.p99_us = percentile(window, 99);
    stats.max_us = window->sorted[count - 1];

    /* Divide each term first. The quotient sum fits in uint64_t and the
     * remainder sum is bounded by count * (count - 1). */
    uint64_t remainders = 0;
    for (size_t i = 0; i < count; ++i) {
        stats.mean_us += window->ring[i] / count;
        remainders += window->ring[i] % count;
    }
    stats.mean_us += remainders / count;
    return stats;
}

static void ingest_stage(struct zlw_watch *watch, enum zlw_stage stage,
                         uint64_t value)
{
    struct zlw_window *current = &watch->current[stage];
    struct zlw_window *baseline = &watch->baseline[stage];
    window_add(current, watch->config.window, value);
    bool learn = zlw_update_stage_cards(
        watch, stage, value, percentile(current, 95), percentile(baseline, 95),
        baseline->count >= watch->config.min_samples);
    if (learn)
        window_add(baseline, watch->config.window, value);
}

static void ingest_auxiliary(struct zlw_watch *watch, const struct zlw_sample *sample)
{
    size_t limit = watch->config.window;
    if (sample->present & ZLW_HAS_ACTIVATION)
        window_add(&watch->activation, limit, sample->activation_us);
    if (sample->present & ZLW_HAS_TOTAL)
        window_add(&watch->total, limit, sample->total_us);
    if (sample->present & ZLW_HAS_BUILD_TOTAL)
        window_add(&watch->build_total, limit, sample->build_total_us);
    if (sample->present & ZLW_HAS_FRAME_P99)
        window_add(&watch->frame_p99, limit, sample->frame_p99_us);
    if (sample->present & ZLW_HAS_ROLLBACK_COUNT) {
        watch->rollback_known = true;
        watch->rollback_count = sample->rollback_count;
    }
}

bool zlw_ingest_sample(struct zlw_watch *watch, const struct zlw_sample *sample)
{
    const uint32_t valid = (ZLW_HAS_BUILD_TOTAL << 1) - 1u;
    if (!watch || !watch->config.window || !sample || !sample->present ||
        (sample->present & ~valid))
        return false;
    for (enum zlw_stage i = 0; i < ZLW_STAGE_COUNT; ++i) {
        if (sample->present & (1u << i))
            ingest_stage(watch, i, sample->stage_us[i]);
    }
    ingest_auxiliary(watch, sample);
    zlw_update_frame_cards(watch, sample,
                           percentile(&watch->current[ZLW_STAGE_FRAME_SWAP], 95),
                           percentile(&watch->baseline[ZLW_STAGE_FRAME_SWAP], 95));
    return true;
}

bool zlw_analyze(const struct zlw_watch *watch, struct zlw_report *report)
{
    if (!watch || !watch->config.window || !report)
        return false;
    for (size_t i = 0; i < ZLW_STAGE_COUNT; ++i) {
        report->stage[i].current = window_stats(&watch->current[i]);
        report->stage[i].baseline = window_stats(&watch->baseline[i]);
        report->stage[i].active_causes =
            ((uint32_t)watch->budget[i].active << ZLW_CAUSE_BUDGET) |
            ((uint32_t)watch->drift[i].active << ZLW_CAUSE_DRIFT);
    }
    for (size_t i = 0; i < ZLW_CAUSE_BUDGET; ++i) {
        report->stage[ZLW_STAGE_FRAME_SWAP].active_causes |=
            (uint32_t)watch->frame[i].active << i;
    }
    report->activation = window_stats(&watch->activation);
    report->total = window_stats(&watch->total);
    report->build_total = window_stats(&watch->build_total);
    report->frame_p99 = window_stats(&watch->frame_p99);
    report->rollback_count = watch->rollback_count;
    report->rollback_known = watch->rollback_known;
    return true;
}
