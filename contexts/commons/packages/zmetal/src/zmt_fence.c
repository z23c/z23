/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zmt_internal.h"

typedef struct { const void *base; size_t bytes; } region;

static bool output_regions(const region *regions, size_t count, size_t first_output)
{
    for (size_t i = first_output; i < count; ++i) {
        for (size_t j = 0; j < i; ++j) {
            if (zmt_overlap(regions[i].base, regions[i].bytes, regions[j].base, regions[j].bytes))
                return false;
        }
    }
    return true;
}

static bool heap_overlaps(zmt_placement a, zmt_placement b)
{
    return a.offset < b.offset + b.bytes && b.offset < a.offset + a.bytes;
}

static bool placements_valid(const zmt_placement *heap, size_t count, size_t pass_count,
                             const zmt_access *accesses, size_t access_count)
{
    for (size_t i = 0; i < count; ++i) {
        zmt_placement a = heap[i];
        if (!a.bytes || a.bytes > UINT64_MAX - a.offset || a.first > a.last ||
            a.last >= pass_count)
            return false;
        for (size_t j = 0; j < i; ++j) {
            zmt_placement b = heap[j];
            if (a.last >= b.first && b.last >= a.first && heap_overlaps(a, b))
                return false;
        }
    }
    for (size_t i = 0; i < access_count; ++i) {
        zmt_access a = accesses[i];
        if (a.pass < heap[a.resource].first || a.pass > heap[a.resource].last)
            return false;
    }
    return true;
}

static bool conflicts(zmt_access a, zmt_access b, const zmt_placement *heap)
{
    if (a.resource == b.resource)
        return a.write || b.write;
    return heap && heap_overlaps(heap[a.resource], heap[b.resource]);
}

static bool pass_conflicts(const zmt_access *accesses, size_t first, size_t middle,
    size_t dst_first, size_t dst_end, const zmt_placement *heap)
{
    for (size_t i = first; i < middle; ++i) {
        for (size_t j = dst_first; j < dst_end; ++j) {
            if (conflicts(accesses[i], accesses[j], heap))
                return true;
        }
    }
    return false;
}

enum { REACHABLE = 1, DIRECT = 2 };

static size_t solve(unsigned char *graph, size_t count, const zmt_access *accesses,
                    size_t access_count, const zmt_placement *heap)
{
    size_t edges = 0, dst_end = 0;
    for (size_t dst = 0; dst < count; ++dst) {
        size_t dst_first = dst_end;
        while (dst_end < access_count && accesses[dst_end].pass == dst)
            ++dst_end;
        if (dst_end == dst_first)
            continue;
        unsigned char *row = graph + dst * count;
        size_t src_end = dst_first;
        while (src_end) {
            size_t src = accesses[src_end - 1].pass;
            size_t src_first = src_end - 1;
            while (src_first && accesses[src_first - 1].pass == src)
                --src_first;
            if (!row[src] && pass_conflicts(accesses, src_first, src_end, dst_first, dst_end, heap)) {
                row[src] = DIRECT;
                ++edges;
                const unsigned char *prior = graph + src * count;
                for (size_t ancestor = 0; ancestor < src; ++ancestor) {
                    if (prior[ancestor] && !row[ancestor])
                        row[ancestor] = REACHABLE;
                }
            }
            src_end = src_first;
        }
    }
    return edges;
}

static void emit(const unsigned char *graph, const zmt_pass *passes, size_t count,
                 zmt_sync *out)
{
    for (size_t dst = 0; dst < count; ++dst) {
        for (size_t src = 0; src < dst; ++src) {
            if (graph[dst * count + src] != DIRECT)
                continue;
            bool cross_queue = passes[src].queue != passes[dst].queue;
            *out++ = (zmt_sync){
                .update_pass = (uint32_t)src, .wait_pass = (uint32_t)dst,
                .update_queue = passes[src].queue, .wait_queue = passes[dst].queue,
                .kind = cross_queue ? ZMT_EVENT : ZMT_FENCE,
                .value = cross_queue ? (uint64_t)src + 1 : 0,
            };
        }
    }
}

static bool fence_buffers(const zmt_pass *passes, size_t count, const zmt_access *accesses,
    size_t access_count, size_t resources, const zmt_placement *heap,
    unsigned char *scratch, size_t scratch_bytes, const zmt_sync *out, size_t capacity,
    const size_t *out_count)
{
    size_t heap_count = heap ? resources : 0;
    if (count > scratch_bytes / count || !zmt_span(scratch, scratch_bytes, 1) ||
        !zmt_span(passes, count, sizeof *passes) || !zmt_span(accesses, access_count, sizeof *accesses) ||
        !zmt_span(heap, heap_count, sizeof *heap) || !zmt_span(out, capacity, sizeof *out) ||
        !zmt_span(out_count, 1, sizeof *out_count))
        return false;
    const region regions[] = {
        { passes, count * sizeof *passes }, { accesses, access_count * sizeof *accesses },
        { heap, heap_count * sizeof *heap }, { scratch, scratch_bytes },
        { out, capacity * sizeof *out }, { out_count, sizeof *out_count },
    };
    return output_regions(regions, sizeof regions / sizeof *regions, 3);
}

zmt_status zmt_fence_solve(const zmt_pass *passes, size_t count,
    const zmt_access *accesses, size_t access_count, size_t resources,
    const zmt_placement *heap, unsigned char *scratch, size_t scratch_bytes,
    zmt_sync *out, size_t capacity, size_t *out_count)
{
    if (!count || !fence_buffers(passes, count, accesses, access_count, resources,
                                  heap, scratch, scratch_bytes, out, capacity, out_count) ||
        !zmt_accesses_valid(accesses, access_count, count, resources))
        return ZMT_INVALID;
    for (size_t i = 0; i < count; ++i) {
        if ((unsigned)passes[i].encoder > ZMT_BLIT)
            return ZMT_INVALID;
    }
    if (heap && !placements_valid(heap, resources, count, accesses, access_count))
        return ZMT_INVALID;
    memset(scratch, 0, count * count);
    size_t edges = solve(scratch, count, accesses, access_count, heap);
    if (edges > capacity)
        return ZMT_FULL;
    emit(scratch, passes, count, out);
    *out_count = edges;
    return ZMT_OK;
}
