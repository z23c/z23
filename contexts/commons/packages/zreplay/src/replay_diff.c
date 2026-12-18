/* SPDX-License-Identifier: Apache-2.0 */
#include "zrep_internal.h"

#include <string.h>

/* Test whole left halves. A single equal midpoint cannot exclude a
 * transient divergence. Total compared bytes form a geometric series. */
static uint32_t first_hash(const uint64_t *a, const uint64_t *b, uint32_t count)
{
    uint32_t lo = 0, hi = count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (memcmp(a + lo, b + lo, (size_t)(mid - lo + 1) * sizeof *a) == 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

static uint32_t first_input(const zrp_log *a, const zrp_log *b, uint32_t count)
{
    uint32_t i = 0;
    while (i < a->run_count && i < b->run_count) {
        zrp_run x = a->storage.runs[i], y = b->storage.runs[i];
        if (x.start != y.start)
            return x.start < y.start ? x.start : y.start;
        if (x.input != y.input)
            return x.start;
        ++i;
    }
    if (i < a->run_count && a->storage.runs[i].start < count)
        return a->storage.runs[i].start;
    if (i < b->run_count && b->storage.runs[i].start < count)
        return b->storage.runs[i].start;
    return count;
}

static uint32_t input_at(const zrp_log *log, uint32_t tick)
{
    zrp_event event;
    return zrp_inspect(log, tick, &event) ? event.input : 0;
}

bool zrp_diff(const zrp_log *a, const zrp_log *b, zrp_report *report)
{
    if (!a || !b || !report)
        return false;
    uint32_t count = a->ticks < b->ticks ? a->ticks : b->ticks;
    uint32_t h = first_hash(a->storage.hashes, b->storage.hashes, count);
    uint32_t r = first_input(a, b, count);
    *report = (zrp_report){
        .first_divergent_tick = h == count && a->ticks == b->ticks ? UINT32_MAX : h,
        .first_input_tick = r == count && a->ticks == b->ticks ? UINT32_MAX : r,
        .left_hash = h < a->ticks ? a->storage.hashes[h] : 0,
        .right_hash = h < b->ticks ? b->storage.hashes[h] : 0,
        .left_input = input_at(a, r), .right_input = input_at(b, r)
    };
    return true;
}
