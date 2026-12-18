/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsd_internal.h"

typedef struct zsd_load {
    double total;
    double by_kind[ZSD_SUBSYSTEM_COUNT];
} zsd_load;

static bool account(const zsd_allocator *allocator, const zsd_assignment *out,
                    uint64_t tick_no, zsd_load *load)
{
    *load = (zsd_load){0};
    for (size_t i = 0; i < allocator->count; ++i) {
        const zsd_record *record = &allocator->records[out[i].entity_index];
        if (!zsd_due(record, &out[i], tick_no,
                     allocator->config.max_skip_ticks, NULL))
            continue;
        double cost = record->desc.cost_us[out[i].tier];
        load->total += cost;
        load->by_kind[out[i].kind] += cost;
        if (!isfinite(load->total) || !isfinite(load->by_kind[out[i].kind]))
            return false;
    }
    return true;
}

static bool over_budget(const zsd_frame *frame, const zsd_load *load)
{
    if (load->total > (double)frame->budget_us) return true;
    for (unsigned i = 0; i < ZSD_SUBSYSTEM_COUNT; ++i) {
        if (load->by_kind[i] > (double)frame->subsystem_budget_us[i])
            return true;
    }
    return false;
}

static double demotion_savings(const zsd_allocator *allocator,
                               const zsd_assignment *candidate,
                               const zsd_assignment *next,
                               uint64_t tick_no)
{
    const zsd_record *record = &allocator->records[candidate->entity_index];
    double before = record->desc.cost_us[candidate->tier];
    double after = 0.0;

    if (zsd_due(record, next, tick_no, allocator->config.max_skip_ticks, NULL))
        after = record->desc.cost_us[next->tier];
    return before - after;
}

static size_t select_demotion(const zsd_allocator *allocator,
                              const zsd_frame *frame,
                              const zsd_assignment *out,
                              const zsd_load *load,
                              zsd_assignment *selected)
{
    size_t best = SIZE_MAX;
    double best_value = 0.0;
    bool total_over = load->total > (double)frame->budget_us;

    for (size_t i = 0; i < allocator->count; ++i) {
        const zsd_record *record = &allocator->records[out[i].entity_index];
        if (zsd_pinned(record) || out[i].tier == ZSD_DORMANT_STAT ||
            !zsd_due(record, &out[i], frame->tick_no,
                     allocator->config.max_skip_ticks, NULL))
            continue;
        bool kind_over = load->by_kind[out[i].kind] >
                         (double)frame->subsystem_budget_us[out[i].kind];
        if (!total_over && !kind_over) continue;

        zsd_assignment next = out[i];
        ++next.tier;
        uint32_t stride = zsimdetail_stride(next.tier);
        next.phase = stride ? (uint32_t)(next.entity_index % stride) : 0;
        double savings = demotion_savings(allocator, &out[i], &next,
                                          frame->tick_no);
        if (savings <= 0.0) continue;
        double value = savings / (0.05 + out[i].importance);
        if (best == SIZE_MAX || value > best_value) {
            best = i;
            best_value = value;
            *selected = next;
        }
    }
    return best;
}

enum zcontract_err zsd_fit_budget(const zsd_allocator *allocator,
                                  const zsd_frame *frame,
                                  zsd_assignment *out, double *total_us,
                                  double by_kind_us[ZSD_SUBSYSTEM_COUNT])
{
    zsd_load load;
    if (!account(allocator, out, frame->tick_no, &load))
        return ZCONTRACT_OVERFLOW;

    while (over_budget(frame, &load)) {
        zsd_assignment next;
        size_t chosen = select_demotion(allocator, frame, out, &load, &next);
        if (chosen == SIZE_MAX) return ZCONTRACT_OVERFLOW;
        out[chosen] = next;
        if (!account(allocator, out, frame->tick_no, &load))
            return ZCONTRACT_OVERFLOW;
    }

    *total_us = load.total;
    for (unsigned i = 0; i < ZSD_SUBSYSTEM_COUNT; ++i)
        by_kind_us[i] = load.by_kind[i];
    return ZCONTRACT_OK;
}
