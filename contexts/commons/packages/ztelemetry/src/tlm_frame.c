/* SPDX-License-Identifier: Apache-2.0 */
#include "ztlm_internal.h"

bool ztlm_init(ztlm_ring *ring, ztlm_frame *storage, size_t cap)
{
    if (!ring || !storage || !cap || cap > SIZE_MAX / sizeof *storage)
        return false;
    *ring = (ztlm_ring){ .frames = storage, .cap = cap };
    return true;
}

static bool valid(const ztlm_ring *r)
{
    return r && r->frames && r->cap <= SIZE_MAX / sizeof *r->frames &&
           r->next < r->cap && r->count <= r->cap &&
           (r->count == r->cap || r->next == r->count);
}

static bool accumulate(ztlm_pass *t, ztlm_pass p)
{
    if (!ztlm_fits(t->cpu_us, p.cpu_us) || !ztlm_fits(t->gpu_us, p.gpu_us) ||
        !ztlm_fits(t->draw_calls, p.draw_calls) ||
        !ztlm_fits(t->visible_instances, p.visible_instances) ||
        !ztlm_fits(t->triangles, p.triangles) ||
        !ztlm_fits(t->streaming_wait_us, p.streaming_wait_us))
        return false;
    t->cpu_us += p.cpu_us;
    t->gpu_us += p.gpu_us;
    t->draw_calls += p.draw_calls;
    t->visible_instances += p.visible_instances;
    t->triangles += p.triangles;
    t->streaming_wait_us += p.streaming_wait_us;
    return true;
}

bool ztlm_record(ztlm_ring *r, const ztlm_pass *passes, size_t count)
{
    if (!valid(r) || !passes || !count || count > ZTLM_MAX_PASSES)
        return false;
    ztlm_frame f = { .pass_count = count };
    for (size_t i = 0; i < count; ++i) {
        if (!accumulate(&f.total, passes[i]))
            return false;
        f.passes[i] = passes[i];
    }
    uint64_t cpu = f.total.cpu_us, gpu = f.total.gpu_us;
    f.elapsed_us = cpu > gpu ? cpu : gpu;
    f.bound = cpu > gpu ? ZTLM_CPU : gpu > cpu ? ZTLM_GPU : ZTLM_BALANCED;
    r->frames[r->next] = f;
    r->next = (r->next + 1) % r->cap;
    if (r->count < r->cap)
        ++r->count;
    return true;
}

/* Select a one-based rank by counting the lower half of each bit prefix. */
static uint64_t percentile(const ztlm_ring *r, size_t percent)
{
    size_t rank = r->count / 100 * percent + (r->count % 100 * percent + 99) / 100;
    uint64_t value = 0, mask = 0;
    for (uint64_t bit = UINT64_C(1) << 63; bit; bit >>= 1) {
        mask |= bit;
        size_t lower = 0;
        for (size_t i = 0; i < r->count; ++i)
            lower += (r->frames[i].elapsed_us & mask) == value;
        if (rank > lower) {
            value |= bit;
            rank -= lower;
        }
    }
    return value;
}

bool ztlm_summarize(const ztlm_ring *r, uint64_t budget_us, ztlm_summary *out)
{
    if (!valid(r) || !out || !r->count)
        return false;
    ztlm_summary s = { .count = r->count };
    s.latest = r->frames[(r->next ? r->next : r->cap) - 1];
    for (size_t i = 0; i < r->count; ++i) {
        uint64_t us = r->frames[i].elapsed_us;
        s.hitches += us > budget_us;
        if (us > s.max)
            s.max = us;
    }
    s.p50 = percentile(r, 50);
    s.p95 = percentile(r, 95);
    s.p99 = percentile(r, 99);
    *out = s;
    return true;
}
