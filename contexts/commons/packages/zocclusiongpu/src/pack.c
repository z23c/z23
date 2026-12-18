/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static_assert(sizeof(zrender_indirect_cmd) == ZCMDBUF_INDEXED_INDIRECT_RECORD_SIZE);
static_assert(offsetof(zrender_indirect_cmd, vertex_offset) == 12);
static_assert(offsetof(zrender_indirect_cmd, first_instance) == 16);

typedef enum {
    OUTSIDE, OCCLUDED, FIRST_PHASE, RESCUED, DEFERRED
} disposition;

typedef struct {
    zog_prepared history, current;
    bool complete;
} frame_pair;

static enum zcontract_err classify(const frame_pair *frames, const struct zcol_aabb *box,
                                  disposition *result)
{
    zog_projection current = zog_project(&frames->current, box);
    if (current.visibility == ZOG_FRUSTUM_CULLED) {
        *result = OUTSIDE;
        return ZCONTRACT_OK;
    }
    zog_projection history = zog_project(&frames->history, box);
    zog_visibility visibility;
    enum zcontract_err err = zog_sample(frames->history.view->hiz, &history, &visibility);
    if (err != ZCONTRACT_OK)
        return err;
    if (visibility != ZOG_HIZ_CULLED) {
        *result = FIRST_PHASE;
        return ZCONTRACT_OK;
    }
    if (!frames->complete) {
        *result = DEFERRED;
        return ZCONTRACT_OK;
    }
    err = zog_sample(frames->current.view->hiz, &current, &visibility);
    *result = visibility == ZOG_HIZ_CULLED ? OCCLUDED : RESCUED;
    return err;
}

static enum zcontract_err tally(const frame_pair *frames, const zog_candidate *input,
                               uint32_t count, zog_stats *stats)
{
    for (uint32_t i = 0; i < count; ++i) {
        if (!zog_bounds_valid(&input[i].bounds))
            return ZCONTRACT_OUT_OF_RANGE;
        disposition result;
        enum zcontract_err err = classify(frames, &input[i].bounds, &result);
        if (err != ZCONTRACT_OK)
            return err;
        stats->frustum_culled += result == OUTSIDE;
        stats->hiz_culled += result == OCCLUDED;
        stats->phase1_visible += result == FIRST_PHASE;
        stats->phase2_rescued += result == RESCUED;
        stats->phase1_deferred += result == DEFERRED;
    }
    stats->tested = count;
    stats->visible = stats->phase1_visible + stats->phase2_rescued;
    stats->phase1_deferred += stats->hiz_culled + stats->phase2_rescued;
    stats->packet_count = (stats->phase1_visible != 0) + (stats->phase2_rescued != 0);
    return ZCONTRACT_OK;
}

static enum zcontract_err check_writes(const zog_span read[], size_t count,
                                       const zog_span write[3])
{
    for (unsigned i = 0; i < 3; ++i) {
        if (!zog_span_valid(write[i]))
            return ZCONTRACT_INVALID_ARG;
        for (unsigned j = 0; j < i; ++j)
            if (zog_overlap(write[i], write[j]))
                return ZCONTRACT_INVALID_ARG;
        for (size_t j = 0; j < count; ++j)
            if (zog_overlap(write[i], read[j]))
                return ZCONTRACT_INVALID_ARG;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err check_spans(const frame_pair *frames, const zog_candidate *input,
                                     uint32_t count, const zog_output *output, zog_stats *stats)
{
    if ((uint64_t)count * sizeof(*input) > SIZE_MAX ||
        output->record_capacity > SIZE_MAX / sizeof(*output->records))
        return ZCONTRACT_OVERFLOW;
    zog_span read[10] = {{input, (size_t)count * sizeof(*input)}, {output, sizeof(*output)}};
    if (!zog_span_valid(read[0]))
        return ZCONTRACT_INVALID_ARG;
    memcpy(read + 2, frames->history.spans, sizeof(frames->history.spans));
    memcpy(read + 6, frames->current.spans, sizeof(frames->current.spans));
    for (unsigned i = 2; i < 10; ++i)
        if (zog_overlap(read[0], read[i]) || zog_overlap(read[1], read[i]))
            return ZCONTRACT_INVALID_ARG;
    if (zog_overlap(read[0], read[1]))
        return ZCONTRACT_INVALID_ARG;
    const zog_span write[3] = {{stats, sizeof(*stats)},
        {output->records, output->record_capacity * sizeof(*output->records)},
        {output->packets, output->packet_capacity}};
    return check_writes(read, 10, write);
}

static bool packet(uint8_t *dst, uint32_t total, uint32_t offset, uint32_t count)
{
    uint32_t stride = ZCMDBUF_INDEXED_INDIRECT_RECORD_SIZE;
    uint32_t args[] = {total * stride, offset * stride, count, stride};
    return zcmdbuf_packet_write(dst, ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, args, 4);
}

static enum zcontract_err encode(const zog_output *output, const zog_stats *stats,
                                 uint8_t packets[2 * ZCMDBUF_PACKET_SIZE])
{
    if (stats->visible > UINT32_MAX / ZCMDBUF_INDEXED_INDIRECT_RECORD_SIZE)
        return ZCONTRACT_OVERFLOW;
    if (stats->visible > output->record_capacity ||
        stats->packet_count * ZCMDBUF_PACKET_SIZE > output->packet_capacity)
        return ZCONTRACT_CAPACITY;
    if (stats->phase1_visible && !packet(packets, stats->visible, 0, stats->phase1_visible))
        return ZCONTRACT_CORRUPT;
    if (stats->phase2_rescued &&
        !packet(packets + (stats->packet_count - 1) * ZCMDBUF_PACKET_SIZE,
                stats->visible, stats->phase1_visible, stats->phase2_rescued))
        return ZCONTRACT_CORRUPT;
    return ZCONTRACT_OK;
}

static void compact(const frame_pair *frames, const zog_candidate *input,
                    const zog_stats *stats, zrender_indirect_cmd *records)
{
    uint32_t first = 0, second = stats->phase1_visible;
    for (uint32_t i = 0; i < stats->tested; ++i) {
        /* Validation and counting already walked the same immutable inputs. */
        disposition result = OUTSIDE;
        (void)classify(frames, &input[i].bounds, &result);
        if (result == FIRST_PHASE)
            records[first++] = input[i].draw;
        if (result == RESCUED)
            records[second++] = input[i].draw;
    }
}

static enum zcontract_err pack(const zog_view *history, const zog_view *current,
                               const zog_candidate *candidates, uint32_t count,
                               const zog_output *output, zog_stats *stats, bool complete)
{
    if (!output || !stats)
        return ZCONTRACT_INVALID_ARG;
    frame_pair frames = {.complete = complete};
    enum zcontract_err err = zog_prepare(history, &frames.history);
    if (err == ZCONTRACT_OK)
        err = complete ? zog_prepare(current, &frames.current)
                       : zog_prepare_projection(current, &frames.current);
    if (err == ZCONTRACT_OK)
        err = check_spans(&frames, candidates, count, output, stats);
    zog_stats result = {0};
    if (err == ZCONTRACT_OK)
        err = tally(&frames, candidates, count, &result);
    uint8_t packets[2 * ZCMDBUF_PACKET_SIZE];
    if (err == ZCONTRACT_OK)
        err = encode(output, &result, packets);
    if (err != ZCONTRACT_OK)
        return err;
    compact(&frames, candidates, &result, output->records);
    if (result.packet_count)
        memcpy(output->packets, packets, result.packet_count * ZCMDBUF_PACKET_SIZE);
    *stats = result;
    return ZCONTRACT_OK;
}

enum zcontract_err zog_cull_phase1(const zog_view *history, const zog_view *current,
                                   const zog_candidate *candidates, uint32_t count,
                                   const zog_output *output, zog_stats *stats)
{
    return pack(history, current, candidates, count, output, stats, false);
}

enum zcontract_err zog_cull_and_pack(const zog_view *history, const zog_view *current,
                                     const zog_candidate *candidates, uint32_t count,
                                     const zog_output *output, zog_stats *stats)
{
    return pack(history, current, candidates, count, output, stats, true);
}
