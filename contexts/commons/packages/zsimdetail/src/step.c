/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsd_internal.h"

static bool frame_ok(const zsd_allocator *allocator, const zsd_frame *frame)
{
    if (!frame || frame->tick_no != allocator->next_tick ||
        frame->tick_no == UINT64_MAX || !isfinite(frame->dt) ||
        frame->dt < 0.0 || !zsd_vec_ok(frame->camera) || !frame->budget_us)
        return false;
    for (unsigned i = 0; i < ZSD_SUBSYSTEM_COUNT; ++i) {
        if (!frame->subsystem_budget_us[i]) return false;
    }
    return true;
}

static bool records_ok(const zsd_allocator *allocator, const zsd_frame *frame)
{
    for (size_t i = 0; i < allocator->capacity; ++i) {
        const zsd_record *record = &allocator->records[i];
        if (!record->used) continue;
        if (!zsd_desc_ok(&record->desc) || record->tier < ZSD_HERO_60HZ ||
            record->tier > ZSD_DORMANT_STAT ||
            !isfinite(record->importance) ||
            !isfinite(record->dt_accum) || record->dt_accum < 0.0 ||
            !isfinite(record->dt_accum + frame->dt) ||
            !isfinite(zsd_importance(record, frame->camera,
                                     &allocator->config)))
            return false;
    }
    return true;
}

static bool buffers_separate(const zsd_allocator *allocator,
                             const zss_governor *governor,
                             const zsd_frame *frame,
                             const zsd_assignment *out, size_t out_capacity,
                             const zsd_report *report)
{
    size_t records_bytes = allocator->capacity * sizeof(*allocator->records);
    size_t out_bytes = out_capacity * sizeof(*out);
    const void *inputs[] = {allocator, governor, frame, allocator->records};
    size_t sizes[] = {sizeof(*allocator), sizeof(*governor), sizeof(*frame),
                      records_bytes};

    for (size_t i = 0; i < sizeof(inputs) / sizeof(*inputs); ++i) {
        if (zsd_overlap(out, out_bytes, inputs[i], sizes[i]) ||
            zsd_overlap(report, sizeof(*report), inputs[i], sizes[i]))
            return false;
    }
    return !zsd_overlap(out, out_bytes, report, sizeof(*report));
}

static enum zcontract_err validate(const zsd_allocator *allocator,
                                   const zss_governor *governor,
                                   const zsd_frame *frame,
                                   const zsd_assignment *out,
                                   size_t out_capacity,
                                   const zsd_report *report,
                                   zss_shed_plan *plan)
{
    if (!zsd_ready(allocator) || !governor || !out || !report)
        return ZCONTRACT_INVALID_ARG;
    if (!zss_compute_shed_plan(governor, plan))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!frame_ok(allocator, frame) || out_capacity < allocator->count ||
        out_capacity > SIZE_MAX / sizeof(*out))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!buffers_separate(allocator, governor, frame, out, out_capacity,
                          report))
        return ZCONTRACT_INVALID_ARG;
    if (!records_ok(allocator, frame)) return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static void stage(const zsd_allocator *allocator, const zss_shed_plan *plan,
                  const zsd_frame *frame, zsd_assignment *out)
{
    size_t item = 0;
    for (size_t i = 0; i < allocator->capacity; ++i) {
        const zsd_record *record = &allocator->records[i];
        if (!record->used) continue;
        double score = zsd_importance(record, frame->camera,
                                      &allocator->config);
        zsd_tier tier = zsd_target_tier(record, score, plan,
                                       &allocator->config);
        uint32_t stride = zsimdetail_stride(tier);
        out[item++] = (zsd_assignment){
            .entity = record->desc.entity, .kind = record->desc.kind,
            .tier = tier, .entity_index = i, .importance = score,
            .phase = stride ? (uint32_t)(i % stride) : 0
        };
    }
}

static void expected_load(const zsd_allocator *allocator,
                          const zsd_assignment *out, double *expected,
                          uint32_t tier_counts[ZSD_TIER_COUNT],
                          uint32_t *shed_count)
{
    for (size_t i = 0; i < allocator->count; ++i) {
        const zsd_record *record = &allocator->records[out[i].entity_index];
        uint32_t stride = zsimdetail_stride(out[i].tier);
        ++tier_counts[out[i].tier];
        if (stride) *expected += 1.0 / (double)stride;
        if (out[i].tier > zsd_natural_tier(record, out[i].importance))
            ++*shed_count;
    }
}

static void commit(zsd_allocator *allocator, zsd_assignment *out,
                   const zsd_frame *frame, zsd_report *report)
{
    for (size_t i = 0; i < allocator->count; ++i) {
        zsd_record *record = &allocator->records[out[i].entity_index];
        record->tier = out[i].tier;
        record->importance = out[i].importance;
        record->dt_accum += frame->dt;
        bool starvation = false;
        out[i].due = zsd_due(record, &out[i], frame->tick_no,
                             allocator->config.max_skip_ticks, &starvation);
        out[i].starvation_due = starvation;
        if (out[i].due) {
            out[i].dt_accum = record->dt_accum;
            out[i].cost_us = record->desc.cost_us[out[i].tier];
            record->dt_accum = 0.0;
            record->skip_ticks = 0;
            ++report->due_this_tick_count;
            report->starvation_due_count += starvation;
        } else if (record->tier == ZSD_DORMANT_STAT) {
            record->skip_ticks = 0;
        } else if (record->skip_ticks < UINT32_MAX) {
            ++record->skip_ticks;
        }
    }
}

static size_t compact(zsd_assignment *out, size_t count)
{
    size_t due = 0;
    for (size_t i = 0; i < count; ++i) {
        if (out[i].due) out[due++] = out[i];
    }
    return due;
}

enum zcontract_err zsimdetail_step(zsd_allocator *allocator,
                                   const zss_governor *governor,
                                   const zsd_frame *frame,
                                   zsd_assignment *out, size_t out_capacity,
                                   zsd_report *report)
{
    zss_shed_plan plan;
    enum zcontract_err error = validate(allocator, governor, frame, out,
                                        out_capacity, report, &plan);
    if (error != ZCONTRACT_OK) return error;
    stage(allocator, &plan, frame, out);

    zsd_report next = {
        .tick_no = frame->tick_no, .budget_us = frame->budget_us,
        .load_balance_ratio = 1.0
    };
    error = zsd_fit_budget(allocator, frame, out, &next.total_assigned_us,
                           next.subsystem_assigned_us);
    if (error != ZCONTRACT_OK) return error;

    double expected = 0.0;
    expected_load(allocator, out, &expected, next.tier_counts,
                  &next.shed_count);
    for (size_t i = 0; i < allocator->count; ++i) {
        if (zsd_pinned(&allocator->records[out[i].entity_index]))
            ++next.hero_preserved_count;
    }
    commit(allocator, out, frame, &next);
    next.load_balance_ratio = expected > 0.0
                                  ? next.due_this_tick_count / expected
                                  : 1.0;
    ++allocator->next_tick;
    compact(out, allocator->count);
    *report = next;
    return ZCONTRACT_OK;
}
