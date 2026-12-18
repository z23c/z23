/* SPDX-License-Identifier: Apache-2.0 */
#include "zrep_internal.h"

static uint32_t frame_before(const zrp_log *log, uint32_t tick)
{
    uint32_t lo = 0, hi = (uint32_t)zrp_frames(log->ticks, log->interval);
    while (hi - lo > 1) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (mid * log->interval <= tick)
            lo = mid;
        else
            hi = mid;
    }
    return lo;
}

bool zrp_inspect(const zrp_log *log, uint32_t tick, zrp_event *event)
{
    if (!log || tick >= log->ticks || !event)
        return false;
    uint32_t lo = 0, hi = log->run_count;
    while (hi - lo > 1) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (log->storage.runs[mid].start <= tick)
            lo = mid;
        else
            hi = mid;
    }
    *event = (zrp_event){.tick = tick, .run_index = lo, .input = log->storage.runs[lo].input,
                         .hash = log->storage.hashes[tick]};
    if (tick % log->interval == 0)
        event->frame = log->storage.frames + (size_t)(tick / log->interval) * log->state_bytes;
    return true;
}

bool zrp_seek(const zrp_log *log, uint32_t tick, void *context,
              zrp_restore_fn restore, zrp_step_fn step, uint32_t *steps)
{
    if (!log || tick >= log->ticks || !restore || !step || !steps)
        return false;
    *steps = 0;
    uint32_t start = frame_before(log, tick) * log->interval;
    zrp_event event;
    if (!zrp_inspect(log, start, &event) || !restore(context, event.frame, log->state_bytes))
        return false;
    uint32_t run = event.run_index;
    const zrp_run *runs = log->storage.runs;
    for (uint32_t i = start + 1; i <= tick; ++i) {
        if (run + 1 < log->run_count && runs[run + 1].start == i)
            ++run;
        if (!step(context, i, runs[run].input))
            return false;
        ++*steps;
    }
    return true;
}
