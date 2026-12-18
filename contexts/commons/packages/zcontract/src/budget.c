/* SPDX-License-Identifier: Apache-2.0 */
#include "zcontract/zcontract.h"

enum zcontract_err zcontract_budget_init(struct zcontract_budget_tracker *tracker,
                                         struct zcontract_budget_limits limits)
{
    if (!tracker)
        return ZCONTRACT_INVALID_ARG;
    *tracker = (struct zcontract_budget_tracker){.limits = limits};
    return ZCONTRACT_OK;
}

static bool valid(const struct zcontract_budget_tracker *t)
{
    return t->next < ZCONTRACT_BUDGET_WINDOW &&
           (t->count == ZCONTRACT_BUDGET_WINDOW || t->count == t->next);
}

enum zcontract_err zcontract_budget_record(struct zcontract_budget_tracker *tracker,
                                           struct zcontract_frame_sample sample)
{
    if (!tracker)
        return ZCONTRACT_INVALID_ARG;
    if (!valid(tracker))
        return ZCONTRACT_CORRUPT;
    tracker->samples[tracker->next] = sample;
    tracker->next = (tracker->next + 1) % ZCONTRACT_BUDGET_WINDOW;
    if (tracker->count < ZCONTRACT_BUDGET_WINDOW)
        ++tracker->count;
    return ZCONTRACT_OK;
}

static uint32_t violations(const struct zcontract_budget_limits *limits,
                           const struct zcontract_frame_sample *s)
{
    uint32_t flags = 0;
    if (s->frame_us > limits->frame_budget_us)
        flags |= ZCONTRACT_OVER_FRAME;
    if (s->cpu_us > limits->cpu_budget_us)
        flags |= ZCONTRACT_OVER_CPU;
    if (s->gpu_us > limits->gpu_budget_us)
        flags |= ZCONTRACT_OVER_GPU;
    if (s->ram_bytes > limits->ram_budget_bytes)
        flags |= ZCONTRACT_OVER_RAM;
    if (s->vram_bytes > limits->vram_budget_bytes)
        flags |= ZCONTRACT_OVER_VRAM;
    if (s->draw_calls > limits->max_draw_calls)
        flags |= ZCONTRACT_OVER_DRAW_CALLS;
    if (s->active_entities > limits->max_entities)
        flags |= ZCONTRACT_OVER_ENTITIES;
    return flags;
}

static uint64_t percentile(const uint64_t *sorted, uint32_t count, unsigned percent)
{
    return sorted[(count * percent - 1) / 100];
}

enum zcontract_err zcontract_budget_summarize(const struct zcontract_budget_tracker *tracker,
                                              struct zcontract_budget_summary *out)
{
    if (!tracker || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!valid(tracker))
        return ZCONTRACT_CORRUPT;
    uint32_t count = tracker->count;
    if (!count)
        return ZCONTRACT_NOT_FOUND;

    uint64_t times[ZCONTRACT_BUDGET_WINDOW];
    uint32_t flags = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const struct zcontract_frame_sample *s = &tracker->samples[i];
        flags |= violations(&tracker->limits, s);
        uint32_t j = i;
        while (j && times[j - 1] > s->frame_us) {
            times[j] = times[j - 1];
            --j;
        }
        times[j] = s->frame_us;
    }
    *out = (struct zcontract_budget_summary){
        percentile(times, count, 50), percentile(times, count, 95),
        percentile(times, count, 99), count, flags
    };
    return ZCONTRACT_OK;
}
