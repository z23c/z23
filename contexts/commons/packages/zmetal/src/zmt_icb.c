/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zmt_internal.h"

#include <math.h>

static bool inheritance_valid(uint32_t flags)
{
    uint32_t known = ZMT_INHERIT_PIPELINE | ZMT_INHERIT_BUFFERS | ZMT_INHERIT_DEPTH_BIAS;
    return (flags & ~known) == 0;
}

bool zmt_icb_valid(const zmt_icb *icb)
{
    return zmt_span(icb, 1, sizeof *icb) && icb->capacity && icb->count <= icb->capacity &&
           inheritance_valid(icb->inheritance) &&
           zmt_span(icb->records, icb->capacity, ZMT_ICB_STRIDE) &&
           !zmt_overlap(icb, sizeof *icb, icb->records, icb->capacity * ZMT_ICB_STRIDE);
}

zmt_status zmt_icb_init(zmt_icb *icb, unsigned char *records, size_t bytes, uint32_t flags)
{
    if (!bytes || bytes % ZMT_ICB_STRIDE || !inheritance_valid(flags) ||
        !zmt_span(icb, 1, sizeof *icb) || !zmt_span(records, bytes, 1) ||
        zmt_overlap(icb, sizeof *icb, records, bytes))
        return ZMT_INVALID;
    *icb = (zmt_icb){ .records = records, .capacity = bytes / ZMT_ICB_STRIDE,
                     .inheritance = flags };
    return ZMT_OK;
}

static bool bias_q16(double value, int32_t *out)
{
    if (!isfinite(value) || value < -32768.0 || value > INT32_MAX / 65536.0)
        return false;
    *out = (int32_t)(value * 65536.0);
    return true;
}

zmt_status zmt_icb_set_depth_bias(zmt_icb *icb, double bias, double slope, double clamp)
{
    int32_t values[3];
    if (!zmt_icb_valid(icb) || icb->count || (icb->inheritance & ZMT_INHERIT_DEPTH_BIAS) ||
        !bias_q16(bias, values) || !bias_q16(slope, values + 1) ||
        !bias_q16(clamp, values + 2))
        return ZMT_INVALID;
    memcpy(icb->depth_bias_q16, values, sizeof values);
    return ZMT_OK;
}

static zmt_status append(zmt_icb *icb, zmt_opcode op, const unsigned char *payload, size_t bytes)
{
    if (icb->count == icb->capacity)
        return ZMT_FULL;
    unsigned char *record = icb->records + icb->count * ZMT_ICB_STRIDE;
    memset(record, 0, ZMT_ICB_STRIDE);
    zmt_put32(record, op);
    zmt_put32(record + 4, icb->inheritance);
    memcpy(record + 8, payload, bytes);
    ++icb->count;
    return ZMT_OK;
}

static bool draw_range(uint32_t first, uint32_t count)
{
    return count && count - 1 <= UINT32_MAX - first;
}

static zmt_status encode_draw(zmt_icb *icb, zmt_opcode op, const void *payload,
                              size_t bytes, size_t expected)
{
    if (!zmt_icb_valid(icb) || bytes != expected || !zmt_span(payload, bytes, 1) ||
        zmt_overlap(icb, sizeof *icb, payload, bytes) ||
        zmt_overlap(icb->records, icb->capacity * ZMT_ICB_STRIDE, payload, bytes))
        return ZMT_INVALID;
    const unsigned char *draw = payload;
    if (!draw_range(zmt_get32(draw + 8), zmt_get32(draw)) ||
        !draw_range(zmt_get32(draw + bytes - 4), zmt_get32(draw + 4)))
        return ZMT_INVALID;
    return append(icb, op, draw, bytes);
}

zmt_status zmt_icb_encode_draw(zmt_icb *icb, const void *payload, size_t bytes)
{
    return encode_draw(icb, ZMT_DRAW, payload, bytes, ZMT_DRAW_BYTES);
}

zmt_status zmt_icb_encode_indexed(zmt_icb *icb, const void *payload, size_t bytes)
{
    return encode_draw(icb, ZMT_DRAW_INDEXED, payload, bytes, ZMT_DRAW_INDEXED_BYTES);
}

static bool threads_valid(const uint32_t threads[3], uint32_t limit)
{
    uint64_t xy = (uint64_t)threads[0] * threads[1];
    return xy && threads[2] && xy <= limit / threads[2];
}

zmt_status zmt_icb_encode_mesh(zmt_icb *icb, zmt_mesh_dispatch mesh, zmt_mesh_limits limits)
{
    if (!zmt_icb_valid(icb) || !threads_valid(mesh.object_threads, limits.object_threads) ||
        !threads_valid(mesh.mesh_threads, limits.mesh_threads))
        return ZMT_INVALID;
    unsigned char payload[36];
    for (size_t i = 0; i < 3; ++i) {
        if (!mesh.groups[i] || mesh.groups[i] > limits.groups[i])
            return ZMT_INVALID;
        zmt_put32(payload + i * 4, mesh.groups[i]);
        zmt_put32(payload + 12 + i * 4, mesh.object_threads[i]);
        zmt_put32(payload + 24 + i * 4, mesh.mesh_threads[i]);
    }
    return append(icb, ZMT_DRAW_MESH_THREADGROUPS, payload, sizeof payload);
}

zmt_status zmt_icb_compact(zmt_icb *icb, const zmt_icb_range *ranges, size_t count)
{
    if (!zmt_icb_valid(icb) || !zmt_span(ranges, count, sizeof *ranges) ||
        zmt_overlap(icb, sizeof *icb, ranges, count * sizeof *ranges) ||
        zmt_overlap(icb->records, icb->capacity * ZMT_ICB_STRIDE, ranges, count * sizeof *ranges))
        return ZMT_INVALID;
    size_t prev_end = 0;
    for (size_t i = 0; i < count; ++i) {
        zmt_icb_range range = ranges[i];
        if (!range.count || range.first < prev_end || range.first > icb->count ||
            range.count > icb->count - range.first)
            return ZMT_INVALID;
        prev_end = range.first + range.count;
    }
    size_t used = 0;
    for (size_t i = 0; i < count; ++i) {
        memmove(icb->records + used * ZMT_ICB_STRIDE,
                icb->records + ranges[i].first * ZMT_ICB_STRIDE,
                ranges[i].count * ZMT_ICB_STRIDE);
        used += ranges[i].count;
    }
    memset(icb->records + used * ZMT_ICB_STRIDE, 0, (icb->count - used) * ZMT_ICB_STRIDE);
    icb->count = used;
    return ZMT_OK;
}
