/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgpuframe/zgpuframe.h"
#include <string.h>
#define ZGPUFRAME_MAGIC UINT32_C(0x5a474652)
#define ZGPUFRAME_GENERATION_MAX UINT32_C(0x3fffffff)
static bool span(const void *p, size_t n, uintptr_t *begin, uintptr_t *end)
{
    if (!p || !n) return false;
    *begin = (uintptr_t)p;
    if (n > UINTPTR_MAX - *begin) return false;
    *end = *begin + n;
    return true;
}
static bool overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t ab, ae, bb, be;
    if (!span(a, an, &ab, &ae) || !span(b, bn, &bb, &be)) return true;
    return ab < be && bb < ae;
}
static bool output_span(const zgpuframe *c, const void *p, size_t n)
{
    return p && !overlap(p, n, c, sizeof *c) &&
           !overlap(p, n, c->storage, sizeof *c->storage) &&
           !overlap(p, n, c->arena, c->arena_size);
}
static bool limits(unsigned frames, unsigned retired, unsigned samples)
{
    return frames >= 2 && frames <= ZGPUFRAME_MAX_FRAMES && retired &&
           retired <= ZGPUFRAME_RETIRE_CAP && samples &&
           samples <= ZGPUFRAME_SAMPLE_CAP;
}
static bool valid_layout(const zgpuframe *c)
{
    uintptr_t begin, end;
    return c && c->magic == ZGPUFRAME_MAGIC && c->storage && c->arena &&
           c->epoch && limits(c->frame_count, c->retire_limit, c->sample_limit) &&
           span(c->arena, c->arena_size, &begin, &end);
}
static bool valid_counters(const zgpuframe *c)
{
    return c->next_frame < c->frame_count && c->retire_head < c->retire_limit &&
           c->retire_count <= c->retire_limit && c->stage_head < ZGPUFRAME_STAGE_CAP &&
           c->stage_count <= ZGPUFRAME_STAGE_CAP && c->sample_next < c->sample_limit &&
           c->sample_count <= c->sample_limit && c->staging_head < c->arena_size &&
           c->staging_tail < c->arena_size && c->staging_used <= c->arena_size;
}
static bool valid(const zgpuframe *c)
{
    return valid_layout(c) && valid_counters(c) &&
           c->state >= ZGPUFRAME_READY && c->state <= ZGPUFRAME_FAILED;
}
static bool ready(const zgpuframe *c)
{
    return valid(c) && c->state == ZGPUFRAME_READY;
}
static bool collection_args(const zgpuframe *c, const uint64_t *resources,
                            size_t capacity, const size_t *count)
{
    if (!valid(c) || !count || capacity > SIZE_MAX / sizeof *resources) return false;
    if (!output_span(c, count, sizeof *count)) return false;
    if (capacity && !output_span(c, resources, capacity * sizeof *resources)) return false;
    return !capacity || !overlap(count, sizeof *count, resources,
                                capacity * sizeof *resources);
}
bool zgpuframe_init(zgpuframe *c, zgpuframe_storage *storage,
                    unsigned frame_count, unsigned retire_limit,
                    unsigned sample_limit, void *arena, size_t arena_size)
{
    uintptr_t begin, end;
    if (!c || !storage || !arena || !limits(frame_count, retire_limit, sample_limit) ||
        !span(arena, arena_size, &begin, &end)) return false;
    if (overlap(c, sizeof *c, storage, sizeof *storage) ||
        overlap(c, sizeof *c, arena, arena_size) ||
        overlap(storage, sizeof *storage, arena, arena_size)) return false;
    memset(storage, 0, sizeof *storage);
    *c = (zgpuframe){.storage = storage, .arena = arena, .arena_size = arena_size,
        .epoch = 1, .magic = ZGPUFRAME_MAGIC, .state = ZGPUFRAME_READY,
        .frame_count = frame_count, .retire_limit = retire_limit,
        .sample_limit = sample_limit};
    return true;
}
static zgpuframe_handle make_handle(const zgpuframe *c, unsigned slot,
                                    uint32_t generation)
{
    return ((uint64_t)c->epoch << 32) | ((uint64_t)generation << 2) | slot;
}
static zgpuframe_frame *resolve(const zgpuframe *c, zgpuframe_handle handle)
{
    if (!ready(c)) return NULL;
    unsigned slot = (unsigned)(handle & 3u);
    if (slot >= c->frame_count) return NULL;
    zgpuframe_frame *f = &c->storage->frames[slot];
    return handle == make_handle(c, slot, f->generation) ? f : NULL;
}
bool zgpuframe_begin(zgpuframe *c, zgpuframe_handle *out)
{
    if (!ready(c) || !output_span(c, out, sizeof *out)) return false;
    *out = 0;
    if (c->submitted == UINT64_MAX) return false;
    zgpuframe_frame *f = &c->storage->frames[c->next_frame];
    if (f->acquired || (f->submitted && f->timeline > c->completed) ||
        f->generation == ZGPUFRAME_GENERATION_MAX) return false;
    uint32_t generation = f->generation + 1;
    *f = (zgpuframe_frame){.timeline = c->submitted + 1,
                           .generation = generation, .acquired = true};
    *out = make_handle(c, c->next_frame, generation);
    return true;
}
bool zgpuframe_submit(zgpuframe *c, zgpuframe_handle handle)
{
    zgpuframe_frame *f = resolve(c, handle);
    if (!f || !f->acquired) return false;
    f->acquired = false;
    f->submitted = true;
    c->submitted = f->timeline;
    c->next_frame = ((unsigned)(handle & 3u) + 1) % c->frame_count;
    return true;
}
static size_t alignment_padding(const zgpuframe *c, size_t offset, size_t alignment)
{
    uintptr_t address = (uintptr_t)c->arena + offset;
    return (size_t)(((uintptr_t)0 - address) & (uintptr_t)(alignment - 1));
}
static void *stage_commit(zgpuframe *c, size_t offset, size_t bytes,
                          size_t advance, uint64_t timeline)
{
    unsigned i = (c->stage_head + c->stage_count) % ZGPUFRAME_STAGE_CAP;
    c->storage->staging[i] = (zgpuframe_staging){
        .timeline = timeline, .offset = offset, .bytes = bytes, .advance = advance};
    c->stage_count++;
    c->staging_used += advance;
    c->staging_head = (offset + bytes) % c->arena_size;
    return c->arena + offset;
}
static bool allocation_input(const zgpuframe_frame *f, size_t bytes, size_t alignment)
{
    return f && f->acquired && bytes && alignment && !(alignment & (alignment - 1));
}
void *zgpuframe_stage(zgpuframe *c, zgpuframe_handle handle,
                      size_t bytes, size_t alignment)
{
    zgpuframe_frame *f = resolve(c, handle);
    if (!allocation_input(f, bytes, alignment) || bytes > c->arena_size ||
        c->stage_count == ZGPUFRAME_STAGE_CAP) return NULL;
    size_t available = c->arena_size - c->staging_used;
    size_t pad = alignment_padding(c, c->staging_head, alignment);
    size_t room = c->arena_size - c->staging_head;
    if (pad <= room && bytes <= room - pad && pad <= available &&
        bytes <= available - pad)
        return stage_commit(c, c->staging_head + pad, bytes, pad + bytes, f->timeline);
    size_t wrap = room;
    pad = alignment_padding(c, 0, alignment);
    if (pad > c->arena_size || bytes > c->arena_size - pad) return NULL;
    size_t span_bytes = pad + bytes;
    if (wrap > available || span_bytes > available - wrap) return NULL;
    return stage_commit(c, pad, bytes, wrap + span_bytes, f->timeline);
}
bool zgpuframe_defer(zgpuframe *c, zgpuframe_handle handle, uint64_t resource)
{
    zgpuframe_frame *f = resolve(c, handle);
    if (!f || !f->acquired || !resource || c->retire_count == c->retire_limit) return false;
    for (unsigned i = 0; i < c->retire_count; ++i) {
        unsigned at = (c->retire_head + i) % c->retire_limit;
        if (c->storage->retired[at].resource == resource) return false;
    }
    unsigned at = (c->retire_head + c->retire_count) % c->retire_limit;
    c->storage->retired[at] = (zgpuframe_retired){resource, f->timeline};
    c->retire_count++;
    return true;
}
static size_t advanced_tail(const zgpuframe *c, size_t advance)
{
    size_t distance = c->arena_size - c->staging_tail;
    return advance < distance ? c->staging_tail + advance : advance - distance;
}
static void release_staging(zgpuframe *c, uint64_t completed)
{
    while (c->stage_count) {
        const zgpuframe_staging *s = &c->storage->staging[c->stage_head];
        if (s->timeline > completed) break;
        c->staging_used -= s->advance;
        c->staging_tail = advanced_tail(c, s->advance);
        c->stage_head = (c->stage_head + 1) % ZGPUFRAME_STAGE_CAP;
        c->stage_count--;
    }
    if (!c->stage_count) c->staging_head = c->staging_tail = 0;
}
bool zgpuframe_poll(zgpuframe *c, uint64_t completed,
                    uint64_t *resources, size_t capacity, size_t *count)
{
    if (!collection_args(c, resources, capacity, count)) return false;
    *count = 0;
    if (!ready(c) || completed < c->completed || completed > c->submitted) return false;
    c->completed = completed;
    release_staging(c, completed);
    while (c->retire_count && *count < capacity) {
        zgpuframe_retired *r = &c->storage->retired[c->retire_head];
        if (r->timeline > completed) break;
        resources[(*count)++] = r->resource;
        *r = (zgpuframe_retired){0};
        c->retire_head = (c->retire_head + 1) % c->retire_limit;
        c->retire_count--;
    }
    return true;
}
bool zgpuframe_timestamps(zgpuframe *c, zgpuframe_handle handle,
                          uint64_t begin_ns, uint64_t end_ns)
{
    zgpuframe_frame *f = resolve(c, handle);
    if (!f || !f->submitted || f->profiled || f->timeline > c->completed ||
        end_ns < begin_ns) return false;
    c->storage->samples[c->sample_next] = end_ns - begin_ns;
    c->sample_next = (c->sample_next + 1) % c->sample_limit;
    if (c->sample_count < c->sample_limit) c->sample_count++;
    f->profiled = true;
    return true;
}
static unsigned percentile_rank(unsigned n, unsigned percent)
{
    return (percent * n + 99) / 100 - 1;
}
static void sort_samples(uint64_t *values, unsigned n)
{
    for (unsigned i = 1; i < n; ++i) {
        uint64_t value = values[i];
        unsigned j = i;
        while (j && values[j - 1] > value) {
            values[j] = values[j - 1];
            --j;
        }
        values[j] = value;
    }
}
bool zgpuframe_profile(zgpuframe *c, zgpuframe_stats *out)
{
    if (!ready(c) || !output_span(c, out, sizeof *out)) return false;
    *out = (zgpuframe_stats){0};
    if (!c->sample_count) return false;
    unsigned n = c->sample_count;
    for (unsigned i = 0; i < n; ++i) c->storage->sorted[i] = c->storage->samples[i];
    sort_samples(c->storage->sorted, n);
    const uint64_t *v = c->storage->sorted;
    *out = (zgpuframe_stats){.p50_ns = v[percentile_rank(n, 50)],
        .p95_ns = v[percentile_rank(n, 95)], .p99_ns = v[percentile_rank(n, 99)],
        .min_ns = v[0], .max_ns = v[n - 1], .count = n};
    return true;
}
unsigned zgpuframe_in_flight(const zgpuframe *c)
{
    if (!valid(c)) return 0;
    unsigned n = 0;
    for (unsigned i = 0; i < c->frame_count; ++i) {
        const zgpuframe_frame *f = &c->storage->frames[i];
        n += f->acquired || (f->submitted && f->timeline > c->completed);
    }
    return n;
}
static void reset_runtime(zgpuframe *c)
{
    zgpuframe_storage *s = c->storage;
    memset(s->frames, 0, sizeof s->frames);
    memset(s->staging, 0, sizeof s->staging);
    memset(s->samples, 0, sizeof s->samples);
    memset(s->sorted, 0, sizeof s->sorted);
    c->submitted = c->completed = 0;
    c->staging_head = c->staging_tail = c->staging_used = 0;
    c->next_frame = c->stage_head = c->stage_count = 0;
    c->sample_next = c->sample_count = 0;
}
bool zgpuframe_mark_lost(zgpuframe *c)
{
    if (!ready(c)) return false;
    reset_runtime(c);
    c->state = ZGPUFRAME_LOST;
    return true;
}
bool zgpuframe_begin_recovery(zgpuframe *c)
{
    if (!valid(c) || c->state != ZGPUFRAME_LOST) return false;
    if (c->epoch == UINT32_MAX) {
        c->state = ZGPUFRAME_FAILED;
        return false;
    }
    c->state = ZGPUFRAME_RECOVERING;
    return true;
}
bool zgpuframe_finish_recovery(zgpuframe *c, uint64_t *resources,
                               size_t capacity, size_t *count)
{
    if (!collection_args(c, resources, capacity, count)) return false;
    *count = 0;
    if (c->state != ZGPUFRAME_RECOVERING || c->retire_count > capacity) return false;
    while (c->retire_count) {
        resources[(*count)++] = c->storage->retired[c->retire_head].resource;
        c->retire_head = (c->retire_head + 1) % c->retire_limit;
        c->retire_count--;
    }
    memset(c->storage->retired, 0, sizeof c->storage->retired);
    c->retire_head = 0;
    c->epoch++;
    c->state = ZGPUFRAME_READY;
    return true;
}
static uint64_t hash_word(uint64_t h, uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i) {
        h = (h ^ (uint8_t)word) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return h;
}
uint64_t zgpuframe_digest(const zgpuframe *c)
{
    if (!valid(c)) return 0;
    uint64_t h = UINT64_C(14695981039346656037);
    uint64_t header[] = {c->epoch, c->state, c->submitted, c->completed,
        c->frame_count, c->next_frame, c->retire_limit, c->retire_head,
        c->retire_count, c->stage_head, c->stage_count, c->staging_head,
        c->staging_tail, c->staging_used, c->sample_limit, c->sample_next,
        c->sample_count};
    for (unsigned i = 0; i < sizeof header / sizeof header[0]; ++i)
        h = hash_word(h, header[i]);
    for (unsigned i = 0; i < c->frame_count; ++i) {
        const zgpuframe_frame *f = &c->storage->frames[i];
        h = hash_word(h, f->timeline);
        h = hash_word(h, f->generation);
        h = hash_word(h, f->acquired | (f->submitted << 1) | (f->profiled << 2));
    }
    for (unsigned i = 0; i < c->retire_count; ++i) {
        const zgpuframe_retired *r = &c->storage->retired[(c->retire_head + i) % c->retire_limit];
        h = hash_word(hash_word(h, r->resource), r->timeline);
    }
    for (unsigned i = 0; i < c->stage_count; ++i) {
        const zgpuframe_staging *s = &c->storage->staging[(c->stage_head + i) % ZGPUFRAME_STAGE_CAP];
        h = hash_word(hash_word(h, s->timeline), s->offset);
        h = hash_word(hash_word(h, s->bytes), s->advance);
    }
    unsigned start = c->sample_count == c->sample_limit ? c->sample_next : 0;
    for (unsigned i = 0; i < c->sample_count; ++i)
        h = hash_word(h, c->storage->samples[(start + i) % c->sample_limit]);
    return h;
}
