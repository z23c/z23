/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zgpuframe/zgpuframe.h"
#include <inttypes.h>
#include <stdio.h>

typedef struct {
    zgpuframe ctx;
    zgpuframe_storage storage;
    alignas(64) unsigned char arena[256];
} fixture;

static bool setup(fixture *f, unsigned frames, unsigned retired, unsigned samples,
                  size_t arena_size)
{
    return zgpuframe_init(&f->ctx, &f->storage, frames, retired, samples,
                          f->arena, arena_size);
}

static zgpuframe_handle acquire(zgpuframe *c)
{
    zgpuframe_handle h = 0;
    assert(zgpuframe_begin(c, &h) && h);
    return h;
}

static void initialization_guards(void)
{
    fixture f;
    zgpuframe empty = {0};
    zgpuframe_handle h = 9;
    union { zgpuframe c; zgpuframe_storage s; } both;
    assert(!zgpuframe_init(NULL, &f.storage, 2, 8, 16, f.arena, 64));
    assert(!zgpuframe_init(&f.ctx, NULL, 2, 8, 16, f.arena, 64));
    assert(!zgpuframe_init(&f.ctx, &f.storage, 2, 8, 16, NULL, 64));
    assert(!zgpuframe_init(&f.ctx, &f.storage, 1, 8, 16, f.arena, 64));
    assert(!zgpuframe_init(&f.ctx, &f.storage, 5, 8, 16, f.arena, 64));
    assert(!zgpuframe_init(&f.ctx, &f.storage, 2, 0, 16, f.arena, 64));
    assert(!zgpuframe_init(&f.ctx, &f.storage, 2, 33, 16, f.arena, 64));
    assert(!zgpuframe_init(&f.ctx, &f.storage, 2, 8, 0, f.arena, 64));
    assert(!zgpuframe_init(&f.ctx, &f.storage, 2, 8, 129, f.arena, 64));
    assert(!zgpuframe_init(&f.ctx, &f.storage, 2, 8, 16, f.arena, 0));
    assert(!zgpuframe_init(&both.c, &both.s, 2, 8, 16, f.arena, 64));
    assert(!zgpuframe_init(&f.ctx, &f.storage, 2, 8, 16, &f.ctx, sizeof f.ctx));
    assert(!zgpuframe_init(&f.ctx, &f.storage, 2, 8, 16,
                           &f.storage, sizeof f.storage));
    assert(!zgpuframe_begin(NULL, &h));
    assert(!zgpuframe_begin(&empty, &h));
    assert(!zgpuframe_poll(NULL, 0, NULL, 0, NULL));
    assert(zgpuframe_digest(NULL) == 0 && zgpuframe_digest(&empty) == 0);
    assert(setup(&f, 2, 8, 16, 64));
    assert(!zgpuframe_begin(&f.ctx, NULL));
    assert(!zgpuframe_begin(&f.ctx, (zgpuframe_handle *)&f.ctx));
    assert(!zgpuframe_submit(&f.ctx, 0));
    assert(!zgpuframe_stage(&f.ctx, 0, 1, 1));
    assert(!zgpuframe_defer(&f.ctx, 0, 1));
}

static void frame_ring(void)
{
    fixture f;
    uint64_t out[4];
    size_t n = 7;
    assert(setup(&f, 2, 8, 16, 128));
    zgpuframe_handle h0 = acquire(&f.ctx);
    assert(zgpuframe_in_flight(&f.ctx) == 1);
    assert(!zgpuframe_begin(&f.ctx, &(zgpuframe_handle){0}));
    assert(zgpuframe_submit(&f.ctx, h0));
    assert(!zgpuframe_submit(&f.ctx, h0));
    zgpuframe_handle h1 = acquire(&f.ctx);
    assert(h1 != h0 && f.storage.frames[1].timeline == 2);
    assert(zgpuframe_submit(&f.ctx, h1));
    assert(zgpuframe_in_flight(&f.ctx) == 2);
    assert(!zgpuframe_begin(&f.ctx, &(zgpuframe_handle){0}));
    assert(!zgpuframe_poll(&f.ctx, 3, out, 4, &n) && n == 0);
    assert(zgpuframe_poll(&f.ctx, 1, out, 4, &n) && n == 0);
    assert(zgpuframe_in_flight(&f.ctx) == 1);
    zgpuframe_handle h2 = acquire(&f.ctx);
    assert((h2 & 3u) == 0 && h2 != h0 && f.storage.frames[0].timeline == 3);
    assert(!zgpuframe_submit(&f.ctx, h0));
    assert(!zgpuframe_stage(&f.ctx, h0, 1, 1));
    assert(!zgpuframe_defer(&f.ctx, h0, 4));
    assert(zgpuframe_submit(&f.ctx, h2));
    assert(!zgpuframe_poll(&f.ctx, 0, out, 4, &n) && n == 0);
    assert(zgpuframe_poll(&f.ctx, 2, out, 4, &n));
    assert(f.ctx.completed == 2 && f.ctx.submitted == 3);
}

static void staging_wrap(void)
{
    fixture f;
    size_t n;
    assert(setup(&f, 2, 8, 16, 64));
    zgpuframe_handle h0 = acquire(&f.ctx);
    unsigned char *p0 = zgpuframe_stage(&f.ctx, h0, 24, 16);
    assert(p0 == f.arena && f.ctx.staging_used == 24);
    assert(zgpuframe_submit(&f.ctx, h0));
    zgpuframe_handle h1 = acquire(&f.ctx);
    unsigned char *p1 = zgpuframe_stage(&f.ctx, h1, 24, 16);
    assert(p1 == f.arena + 32 && !((uintptr_t)p1 & 15));
    assert(f.ctx.staging_used == 56 && f.ctx.staging_head == 56);
    assert(zgpuframe_submit(&f.ctx, h1));
    assert(zgpuframe_poll(&f.ctx, 1, NULL, 0, &n));
    assert(f.ctx.staging_used == 32 && f.ctx.staging_tail == 24);
    zgpuframe_handle h2 = acquire(&f.ctx);
    unsigned char *p2 = zgpuframe_stage(&f.ctx, h2, 24, 16);
    assert(p2 == f.arena && f.ctx.staging_used == 64);
    assert(f.ctx.staging_head == 24 && f.ctx.staging_tail == 24);
    assert(!zgpuframe_stage(&f.ctx, h2, 1, 1));
    assert(zgpuframe_submit(&f.ctx, h2));
    assert(zgpuframe_poll(&f.ctx, 2, NULL, 0, &n));
    assert(f.ctx.staging_used == 32 && f.ctx.staging_tail == 56);
    assert(zgpuframe_poll(&f.ctx, 3, NULL, 0, &n));
    assert(!f.ctx.staging_used && !f.ctx.staging_head && !f.ctx.staging_tail);
    zgpuframe_handle h3 = acquire(&f.ctx);
    size_t high = (size_t)1 << (sizeof(size_t) * 8 - 1);
    assert(!zgpuframe_stage(&f.ctx, h3, 0, 1));
    assert(!zgpuframe_stage(&f.ctx, h3, 1, 0));
    assert(!zgpuframe_stage(&f.ctx, h3, 1, 3));
    assert(!zgpuframe_stage(&f.ctx, h3, SIZE_MAX, 16));
    assert(!zgpuframe_stage(&f.ctx, h3, 1, high));
}

static void staging_metadata_limit(void)
{
    fixture f;
    assert(setup(&f, 2, 8, 16, 256));
    zgpuframe_handle h = acquire(&f.ctx);
    for (unsigned i = 0; i < ZGPUFRAME_STAGE_CAP; ++i)
        assert(zgpuframe_stage(&f.ctx, h, 1, 1) == f.arena + i);
    assert(f.ctx.stage_count == ZGPUFRAME_STAGE_CAP && f.ctx.staging_used == 64);
    assert(!zgpuframe_stage(&f.ctx, h, 1, 1));
}

static void reclamation_guards(zgpuframe *c, uint64_t completed,
                               uint64_t *out, size_t *n)
{
    assert(!zgpuframe_poll(c, completed, NULL, 1, n));
    assert(!zgpuframe_poll(c, completed, out, 4, NULL));
    assert(!zgpuframe_poll(c, completed, (uint64_t *)c, 4, n));
    assert(!zgpuframe_poll(c, completed, out, 4, (size_t *)out));
    assert(c->completed == completed - 1);
}

static void reclamation(void)
{
    fixture f;
    uint64_t out[4];
    size_t n;
    assert(setup(&f, 3, 4, 16, 128));
    zgpuframe_handle h0 = acquire(&f.ctx);
    assert(zgpuframe_defer(&f.ctx, h0, 11) && zgpuframe_submit(&f.ctx, h0));
    zgpuframe_handle h1 = acquire(&f.ctx);
    assert(zgpuframe_defer(&f.ctx, h1, 12));
    assert(zgpuframe_defer(&f.ctx, h1, 13) && zgpuframe_submit(&f.ctx, h1));
    assert(zgpuframe_poll(&f.ctx, 1, out, 4, &n) && n == 1 && out[0] == 11);
    zgpuframe_handle h2 = acquire(&f.ctx);
    assert(!zgpuframe_defer(&f.ctx, h2, 12));
    assert(!zgpuframe_defer(&f.ctx, h2, 0));
    assert(zgpuframe_defer(&f.ctx, h2, 14));
    assert(zgpuframe_defer(&f.ctx, h2, 15));
    assert(!zgpuframe_defer(&f.ctx, h2, 16));
    reclamation_guards(&f.ctx, 2, out, &n);
    assert(zgpuframe_submit(&f.ctx, h2));
    assert(!zgpuframe_defer(&f.ctx, h2, 16));
    assert(zgpuframe_poll(&f.ctx, 2, out, 1, &n) && n == 1 && out[0] == 12);
    assert(zgpuframe_poll(&f.ctx, 2, out, 4, &n) && n == 1 && out[0] == 13);
    assert(zgpuframe_poll(&f.ctx, 3, NULL, 0, &n) && n == 0);
    assert(f.ctx.retire_count == 2);
    assert(zgpuframe_poll(&f.ctx, 3, out, 4, &n) && n == 2);
    assert(out[0] == 14 && out[1] == 15 && !f.ctx.retire_count);
}

static void terminal_recovery(zgpuframe *c)
{
    size_t n;
    assert(zgpuframe_mark_lost(c) && zgpuframe_begin_recovery(c));
    assert(zgpuframe_finish_recovery(c, NULL, 0, &n) && n == 0);
    c->epoch = UINT32_MAX;
    assert(zgpuframe_mark_lost(c));
    assert(!zgpuframe_begin_recovery(c) && c->state == ZGPUFRAME_FAILED);
    assert(!zgpuframe_finish_recovery(c, NULL, 0, &n));
}

static void device_loss(void)
{
    fixture f;
    uint64_t out[2];
    size_t n;
    assert(setup(&f, 2, 4, 16, 64));
    zgpuframe_handle h0 = acquire(&f.ctx);
    assert(zgpuframe_stage(&f.ctx, h0, 8, 8));
    assert(zgpuframe_defer(&f.ctx, h0, 77) && zgpuframe_submit(&f.ctx, h0));
    zgpuframe_handle h1 = acquire(&f.ctx);
    assert(zgpuframe_stage(&f.ctx, h1, 8, 8));
    assert(zgpuframe_defer(&f.ctx, h1, 78));
    assert(zgpuframe_mark_lost(&f.ctx));
    assert(f.ctx.state == ZGPUFRAME_LOST && !zgpuframe_in_flight(&f.ctx));
    assert(!f.ctx.submitted && !f.ctx.completed && !f.ctx.staging_used);
    assert(f.ctx.retire_count == 2 && !zgpuframe_mark_lost(&f.ctx));
    assert(!zgpuframe_submit(&f.ctx, h0) && !zgpuframe_stage(&f.ctx, h1, 1, 1));
    assert(!zgpuframe_defer(&f.ctx, h0, 79));
    assert(!zgpuframe_poll(&f.ctx, 1, out, 2, &n) && n == 0);
    assert(!zgpuframe_finish_recovery(&f.ctx, out, 2, &n) && n == 0);
    assert(zgpuframe_begin_recovery(&f.ctx));
    assert(f.ctx.state == ZGPUFRAME_RECOVERING);
    assert(!zgpuframe_finish_recovery(&f.ctx, out, 1, &n) && n == 0);
    assert(f.ctx.retire_count == 2);
    assert(zgpuframe_finish_recovery(&f.ctx, out, 2, &n));
    assert(n == 2 && out[0] == 77 && out[1] == 78);
    assert(f.ctx.state == ZGPUFRAME_READY && f.ctx.epoch == 2);
    assert(!zgpuframe_submit(&f.ctx, h0) && !zgpuframe_stage(&f.ctx, h1, 1, 1));
    zgpuframe_handle fresh = acquire(&f.ctx);
    assert(fresh != h0 && zgpuframe_submit(&f.ctx, fresh));
    assert(zgpuframe_poll(&f.ctx, 1, NULL, 0, &n));
    terminal_recovery(&f.ctx);
}

static void timeline_overflow(void)
{
    fixture f;
    zgpuframe_handle h = 7;
    assert(setup(&f, 2, 4, 16, 64));
    f.ctx.submitted = f.ctx.completed = UINT64_MAX;
    assert(!zgpuframe_begin(&f.ctx, &h) && h == 0);
}

static uint64_t profile_window(void)
{
    fixture f;
    zgpuframe_stats stats;
    size_t n;
    assert(setup(&f, 2, 4, 100, 64));
    assert(!zgpuframe_profile(&f.ctx, &stats));
    for (unsigned i = 0; i < 100; ++i) {
        zgpuframe_handle h = acquire(&f.ctx);
        assert(zgpuframe_submit(&f.ctx, h));
        if (!i) assert(!zgpuframe_timestamps(&f.ctx, h, 0, 1));
        assert(zgpuframe_poll(&f.ctx, i + 1, NULL, 0, &n));
        uint64_t duration = (i * 37) % 100 + 1;
        if (!i) assert(!zgpuframe_timestamps(&f.ctx, h, 10, 9));
        assert(zgpuframe_timestamps(&f.ctx, h, 1000, 1000 + duration));
        assert(!zgpuframe_timestamps(&f.ctx, h, 0, 1));
    }
    assert(zgpuframe_profile(&f.ctx, &stats));
    assert(stats.count == 100 && stats.p50_ns == 50 && stats.p95_ns == 95);
    assert(stats.p99_ns == 99 && stats.min_ns == 1 && stats.max_ns == 100);
    zgpuframe_handle h = acquire(&f.ctx);
    assert(zgpuframe_submit(&f.ctx, h));
    assert(zgpuframe_poll(&f.ctx, 101, NULL, 0, &n));
    assert(zgpuframe_timestamps(&f.ctx, h, 0, 101));
    assert(zgpuframe_profile(&f.ctx, &stats));
    assert(stats.count == 100 && stats.p50_ns == 51 && stats.p95_ns == 96);
    assert(stats.p99_ns == 100 && stats.min_ns == 2 && stats.max_ns == 101);
    assert(!zgpuframe_profile(&f.ctx, NULL));
    assert(!zgpuframe_profile(&f.ctx, (zgpuframe_stats *)&f.ctx));
    return zgpuframe_digest(&f.ctx);
}

static uint64_t digest_scenario(void)
{
    fixture f;
    zgpuframe_handle handles[6];
    uint64_t out[2];
    size_t n;
    assert(setup(&f, 3, 8, 16, 128));
    for (unsigned i = 0; i < 6; ++i) {
        handles[i] = acquire(&f.ctx);
        assert(zgpuframe_stage(&f.ctx, handles[i], 13, 16));
        assert(zgpuframe_defer(&f.ctx, handles[i], i + 1));
        assert(zgpuframe_submit(&f.ctx, handles[i]));
        if (i) {
            assert(zgpuframe_poll(&f.ctx, i, out, 2, &n) && n == 1);
            assert(out[0] == i);
            assert(zgpuframe_timestamps(&f.ctx, handles[i - 1], 100, 100 + i * 7));
        }
    }
    assert(zgpuframe_poll(&f.ctx, 6, out, 2, &n) && n == 1 && out[0] == 6);
    assert(zgpuframe_timestamps(&f.ctx, handles[5], 100, 142));
    return zgpuframe_digest(&f.ctx);
}

int main(void)
{
    initialization_guards();
    frame_ring();
    staging_wrap();
    staging_metadata_limit();
    reclamation();
    device_loss();
    timeline_overflow();
    uint64_t profile_digest = profile_window();
    uint64_t first = digest_scenario();
    uint64_t second = digest_scenario();
    assert(first == second);
    assert(profile_digest != first);
    uint64_t digest = profile_digest ^ first;
    assert(digest == UINT64_C(0xed9293e9c06a3f77));
    printf("%016" PRIx64 "\n", digest);
    return fflush(stdout) != 0;
}
