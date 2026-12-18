/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zmt_internal.h"

static bool align_up(uint64_t value, uint64_t align, uint64_t *out)
{
    uint64_t mask = align - 1;
    return zmt_add(value, (0 - value) & mask, out);
}

static bool heap_buffers(const zmt_heap_resource *resources, size_t count,
    const zmt_access *accesses, size_t access_count, const zmt_placement *out,
    const zmt_heap_stats *stats)
{
    if (!zmt_span(resources, count, sizeof *resources) ||
        !zmt_span(accesses, access_count, sizeof *accesses) ||
        !zmt_span(out, count, sizeof *out) || !zmt_span(stats, 1, sizeof *stats))
        return false;
    size_t resource_bytes = count * sizeof *resources;
    size_t access_bytes = access_count * sizeof *accesses;
    size_t out_bytes = count * sizeof *out;
    return !zmt_overlap(out, out_bytes, stats, sizeof *stats) &&
           !zmt_overlap(out, out_bytes, resources, resource_bytes) &&
           !zmt_overlap(out, out_bytes, accesses, access_bytes) &&
           !zmt_overlap(stats, sizeof *stats, resources, resource_bytes) &&
           !zmt_overlap(stats, sizeof *stats, accesses, access_bytes);
}

static zmt_placement lifetime(size_t resource, uint64_t bytes,
    const zmt_access *accesses, size_t count)
{
    zmt_placement result = { .bytes = bytes, .first = UINT32_MAX };
    for (size_t i = 0; i < count; ++i) {
        if (accesses[i].resource != resource)
            continue;
        if (accesses[i].pass < result.first)
            result.first = accesses[i].pass;
        result.last = accesses[i].pass;
    }
    return result;
}

static bool place(zmt_placement next, uint64_t align, const zmt_placement *previous,
                  size_t count, uint64_t *out_offset)
{
    uint64_t offset = 0;
    for (;;) {
        uint64_t next_offset = offset, cand_end = 0;
        if (!zmt_add(offset, next.bytes, &cand_end))
            return false;
        for (size_t i = 0; i < count; ++i) {
            zmt_placement old = previous[i];
            if (old.last < next.first || next.last < old.first)
                continue;
            uint64_t end = 0;
            if (!zmt_add(old.offset, old.bytes, &end))
                return false;
            if (old.offset < cand_end && offset < end && next_offset < end)
                next_offset = end;
        }
        if (next_offset == offset) {
            *out_offset = offset;
            return true;
        }
        if (!align_up(next_offset, align, &offset))
            return false;
    }
}

static uint32_t basis_points(uint64_t saved, uint64_t baseline)
{
    uint32_t low = 0, high = 10000;
    while (low < high) {
        uint32_t mid = low + (high - low + 1) / 2;
        uint64_t required = (baseline / 10000) * mid +
                            ((baseline % 10000) * mid + 9999) / 10000;
        if (saved >= required)
            low = mid;
        else
            high = mid - 1;
    }
    return low;
}

static bool validate_resources(const zmt_heap_resource *resources, size_t count,
                               const zmt_access *accesses, size_t access_count,
                               uint64_t *out_baseline)
{
    uint64_t baseline = 0;
    for (size_t i = 0; i < count; ++i) {
        zmt_heap_resource r = resources[i];
        if (!r.bytes || !r.alignment || (r.alignment & (r.alignment - 1)) ||
            !align_up(baseline, r.alignment, &baseline) || !zmt_add(baseline, r.bytes, &baseline))
            return false;
        zmt_placement used = lifetime(i, r.bytes, accesses, access_count);
        if (used.first > used.last)
            return false;
    }
    *out_baseline = baseline;
    return true;
}

zmt_status zmt_heap_plan(const zmt_heap_resource *resources, size_t count,
    const zmt_access *accesses, size_t access_count, size_t pass_count,
    zmt_placement *out, zmt_heap_stats *stats)
{
    if (!count || !access_count || !heap_buffers(resources, count, accesses, access_count, out, stats) ||
        !zmt_accesses_valid(accesses, access_count, pass_count, count))
        return ZMT_INVALID;
    uint64_t baseline = 0;
    if (!validate_resources(resources, count, accesses, access_count, &baseline))
        return ZMT_INVALID;
    uint64_t peak = 0;
    for (size_t i = 0; i < count; ++i) {
        zmt_placement next = lifetime(i, resources[i].bytes, accesses, access_count);
        uint64_t placed_offset = 0;
        if (!place(next, resources[i].alignment, out, i, &placed_offset))
            return ZMT_INVALID;
        next.offset = placed_offset;
        out[i] = next;
        if (peak < next.offset + next.bytes)
            peak = next.offset + next.bytes;
    }
    uint64_t saved = peak < baseline ? baseline - peak : 0;
    *stats = (zmt_heap_stats){ baseline, peak, saved, basis_points(saved, baseline) };
    return ZMT_OK;
}
