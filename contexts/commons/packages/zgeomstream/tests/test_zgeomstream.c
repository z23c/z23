/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "zgeomstream/zgeomstream.h"
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#define IDS 32
#define JOBS 8
#define BYTES 64
struct fixture {
    struct zgs_streamer s;
    struct zgs_page pages[16];
    struct zgs_job jobs[JOBS];
    uint8_t compressed[JOBS][BYTES], uncompressed[JOBS][BYTES];
    unsigned polls[IDS], reads, uploads, retires, releases;
    uint64_t failed_id;
    bool fail_read, fail_decode, fail_upload, fail_retire;
};
static bool begin_read(void *ctx, uint64_t id, uint8_t *dst, size_t cap)
{
    struct fixture *f = ctx;
    assert(id < IDS && cap == BYTES);
    memset(dst, (int)id, cap);
    f->polls[id] = 0;
    ++f->reads;
    return !f->fail_read && id != f->failed_id;
}
static enum zgs_io_result poll_read(void *ctx, uint64_t id)
{
    struct fixture *f = ctx;
    assert(id < IDS);
    return f->polls[id]++ ? ZGS_IO_COMPLETE : ZGS_IO_PENDING;
}
static bool decode(void *ctx, uint64_t id, const uint8_t *src, size_t sn,
                   uint8_t *dst, size_t dn)
{
    struct fixture *f = ctx;
    const struct zgs_page *p = zgs_find_page(&f->s, id);
    assert(id < IDS && sn == BYTES && p && dn == p->uncompressed_vram_bytes);
    for (size_t i = 0; i < dn; ++i) dst[i] = (uint8_t)(src[i] ^ id);
    return !f->fail_decode;
}
static bool upload(void *ctx, uint64_t id, const uint8_t *src, size_t bytes,
                   uint64_t fence)
{
    struct fixture *f = ctx;
    const struct zgs_page *page = zgs_find_page(&f->s, id);
    assert(page && src && bytes == page->uncompressed_vram_bytes && fence > f->s.completed_fence);
    if (page->parent_page_id) {
        const struct zgs_page *parent = zgs_find_page(&f->s, page->parent_page_id);
        assert(parent && parent->state == ZGS_PAGE_RESIDENT);
    }
    ++f->uploads;
    return !f->fail_upload;
}
static bool retire(void *ctx, uint64_t id, uint64_t fence)
{
    struct fixture *f = ctx;
    const struct zgs_page *page = zgs_find_page(&f->s, id);
    assert(page && page->state == ZGS_PAGE_RESIDENT && !page->pinned);
    assert(fence > f->s.completed_fence);
    for (size_t i = 0; i < f->s.page_count; ++i)
        if (f->s.pages[i].parent_page_id == id)
            assert(f->s.pages[i].state == ZGS_PAGE_MISSING);
    ++f->retires;
    return !f->fail_retire;
}
static void release(void *ctx, uint64_t id)
{
    struct fixture *f = ctx;
    const struct zgs_page *page = zgs_find_page(&f->s, id);
    assert(page && page->state == ZGS_PAGE_MISSING);
    ++f->releases;
}
static void prepare(struct fixture *f)
{
    memset(f, 0, sizeof(*f));
    for (size_t i = 0; i < JOBS; ++i) {
        f->jobs[i].compressed = f->compressed[i];
        f->jobs[i].uncompressed = f->uncompressed[i];
        f->jobs[i].compressed_capacity = BYTES;
        f->jobs[i].uncompressed_capacity = BYTES;
    }
}
static void initialize(struct fixture *f, uint64_t budget)
{
    prepare(f);
    struct zgs_callbacks callbacks = {
        .context = f, .read_begin = begin_read, .read_poll = poll_read,
        .decompress = decode, .upload = upload, .retire = retire, .release = release
    };
    assert(zgs_streamer_init(&f->s, f->pages, 16, f->jobs, JOBS, budget,
                             &callbacks) == ZGS_OK);
}
static void add_full(struct fixture *f, uint64_t id, uint64_t parent,
                     double metric, uint64_t bytes, bool pinned)
{
    struct zgs_page_desc d = {
        .page_id = id, .parent_page_id = parent, .compressed_bytes = BYTES,
        .uncompressed_vram_bytes = bytes, .screen_error_metric = metric,
        .center = {(double)id * 3, 0, 12}, .radius = 0.5, .pinned = pinned
    };
    assert(zgs_register_page(&f->s, &d) == ZGS_OK);
}
static void add(struct fixture *f, uint64_t id, uint64_t parent, double metric,
                bool pinned)
{
    add_full(f, id, parent, metric, BYTES, pinned);
}
static uint64_t bytes_in(const struct fixture *f, enum zgs_page_state state)
{
    uint64_t bytes = 0;
    for (size_t i = 0; i < f->s.page_count; ++i)
        if (f->s.pages[i].state == state) bytes += f->s.pages[i].uncompressed_vram_bytes;
    return bytes;
}
static void check_page(const struct fixture *f, const struct zgs_page *page)
{
    if (page->pinned) assert(page->state != ZGS_PAGE_EVICTING);
    if (page->parent_page_id && page->state != ZGS_PAGE_MISSING) {
        const struct zgs_page *parent = zgs_find_page(&f->s, page->parent_page_id);
        assert(parent && parent->state == ZGS_PAGE_RESIDENT);
    }
    if (page->state == ZGS_PAGE_UPLOADING || page->state == ZGS_PAGE_EVICTING)
        assert(page->fence > f->s.completed_fence);
    if (page->state != ZGS_PAGE_EVICTING) return;
    for (size_t i = 0; i < f->s.page_count; ++i)
        if (f->s.pages[i].parent_page_id == page->page_id)
            assert(f->s.pages[i].state == ZGS_PAGE_MISSING);
}
static void check_invariants(const struct fixture *f)
{
    const struct zgs_streamer *s = &f->s;
    assert(s->active_vram_bytes <= s->vram_budget_bytes);
    assert(s->retiring_vram_bytes <= s->vram_budget_bytes - s->active_vram_bytes);
    uint64_t active = bytes_in(f, ZGS_PAGE_UPLOADING) + bytes_in(f, ZGS_PAGE_RESIDENT);
    assert(active == s->active_vram_bytes);
    assert(bytes_in(f, ZGS_PAGE_EVICTING) == s->retiring_vram_bytes);
    for (size_t i = 0; i < s->page_count; ++i) check_page(f, &s->pages[i]);
}
static struct zgs_view view(double x, double vx)
{
    return (struct zgs_view){
        .position = {x, 0, 0}, .velocity = {vx, 0, 0},
        .projection_scale = 100, .prediction_seconds = 1, .error_threshold = 0.01
    };
}
static void finish_load(struct fixture *f, uint64_t id)
{
    assert(zgs_request_page(&f->s, id) == ZGS_OK);
    assert(zgs_pump(&f->s, BYTES, f->s.completed_fence) == ZGS_OK);
    assert(zgs_pump(&f->s, BYTES, f->s.completed_fence) == ZGS_OK);
    const struct zgs_page *page = zgs_find_page(&f->s, id);
    assert(page && page->state == ZGS_PAGE_UPLOADING);
    assert(zgs_advance_fence(&f->s, page->fence) == ZGS_OK);
    assert(page->state == ZGS_PAGE_RESIDENT);
    check_invariants(f);
}
static void priority_and_selection(void)
{
    struct fixture f;
    initialize(&f, 512);
    add(&f, 1, 0, 30, true);
    add(&f, 2, 1, 10, false);
    add(&f, 3, 1, 10, false);
    add(&f, 4, 2, 20, false);
    finish_load(&f, 1);
    assert(zgs_update_view(&f.s, &(struct zgs_view){
        .projection_scale = 100, .velocity = {-8, 0, 0}, .prediction_seconds = 1
    }) == ZGS_OK);
    uint64_t ids[4];
    size_t count = 0;
    assert(zgs_select_pages(&f.s, ids, 4, &count) == ZGS_OK);
    assert(count == 2 && ids[0] == 2 && ids[1] == 3);
    assert(zgs_find_page(&f.s, 2)->priority > zgs_find_page(&f.s, 3)->priority);
    assert(zgs_schedule(&f.s, 1, &count) == ZGS_OK && count == 1);
    assert(zgs_find_page(&f.s, 2)->state == ZGS_PAGE_READING);
    assert(zgs_find_page(&f.s, 4)->state == ZGS_PAGE_MISSING);
}
static void fly_through(void)
{
    struct fixture f;
    initialize(&f, 256);
    add(&f, 1, 0, 30, true);
    add(&f, 2, 1, 18, false); add(&f, 3, 1, 4, false);
    add(&f, 4, 2, 16, false); add(&f, 5, 2, 2, false);
    add(&f, 6, 3, 12, false); add(&f, 7, 3, 1, false);
    uint64_t completed = 0;
    for (unsigned frame = 0; frame < 48; ++frame) {
        struct zgs_view v = view((double)(frame % 13), (double)(frame % 5) - 2);
        assert(zgs_update_view(&f.s, &v) == ZGS_OK);
        size_t started;
        assert(zgs_schedule(&f.s, JOBS, &started) == ZGS_OK);
        assert(zgs_pump(&f.s, 96, completed) == ZGS_OK);
        if (completed + 1 < f.s.next_fence) ++completed;
        check_invariants(&f);
    }
    for (unsigned i = 0; i < 16; ++i) {
        size_t started;
        assert(zgs_schedule(&f.s, JOBS, &started) == ZGS_OK);
        assert(zgs_pump(&f.s, 256, f.s.next_fence - 1) == ZGS_OK);
        check_invariants(&f);
    }
    assert(f.uploads >= 7 && f.retires && f.releases);
    assert(zgs_find_page(&f.s, 1)->state == ZGS_PAGE_RESIDENT);
}
static void reject_future_fence(struct fixture *f)
{
    unsigned char before[sizeof(*f)];
    memcpy(before, f, sizeof(before));
    assert(zgs_advance_fence(&f->s, f->s.next_fence) == ZGS_ERR_INVALID);
    assert(memcmp(before, f, sizeof(before)) == 0);
    assert(zgs_pump(&f->s, BYTES, UINT64_MAX) == ZGS_ERR_INVALID);
    assert(memcmp(before, f, sizeof(before)) == 0);
}
static void fences_and_budget(void)
{
    struct fixture f;
    initialize(&f, 192);
    add(&f, 1, 0, 30, true); add(&f, 2, 1, 1, false);
    add(&f, 3, 1, 20, false); add(&f, 4, 1, 10, false);
    finish_load(&f, 1); finish_load(&f, 2); finish_load(&f, 3);
    assert(f.s.active_vram_bytes == 192);
    assert(zgs_request_page(&f.s, 4) == ZGS_OK);
    assert(zgs_pump(&f.s, BYTES, f.s.completed_fence) == ZGS_OK);
    assert(zgs_pump(&f.s, BYTES, f.s.completed_fence) == ZGS_OK);
    const struct zgs_page *victim = zgs_find_page(&f.s, 2);
    assert(victim->state == ZGS_PAGE_EVICTING && f.releases == 0);
    assert(f.s.active_vram_bytes == 128 && f.s.retiring_vram_bytes == 64);
    assert(zgs_find_page(&f.s, 4)->state == ZGS_PAGE_UPLOAD_READY);
    uint64_t fence = victim->fence;
    reject_future_fence(&f);
    assert(zgs_pump(&f.s, BYTES, fence - 1) == ZGS_OK && f.releases == 0);
    assert(victim->state == ZGS_PAGE_EVICTING);
    assert(zgs_pump(&f.s, BYTES, fence) == ZGS_OK && f.releases == 1);
    assert(victim->state == ZGS_PAGE_MISSING);
    const struct zgs_page *uploading = zgs_find_page(&f.s, 4);
    assert(uploading->state == ZGS_PAGE_UPLOADING);
    assert(f.s.active_vram_bytes == 192 && f.s.retiring_vram_bytes == 0);
    assert(zgs_find_page(&f.s, 1)->state == ZGS_PAGE_RESIDENT);
    uint64_t upload_fence = uploading->fence;
    reject_future_fence(&f);
    assert(zgs_advance_fence(&f.s, upload_fence - 1) == ZGS_OK);
    assert(uploading->state == ZGS_PAGE_UPLOADING && f.s.active_vram_bytes == 192);
    assert(zgs_advance_fence(&f.s, upload_fence) == ZGS_OK);
    assert(uploading->state == ZGS_PAGE_RESIDENT);
    assert(zgs_set_vram_budget(&f.s, 64) == ZGS_ERR_BUDGET);
    assert(f.s.vram_budget_bytes == 192);
    assert(zgs_advance_fence(&f.s, f.s.completed_fence - 1) == ZGS_ERR_INVALID);
    check_invariants(&f);
}
static void cycle_and_registration_guards(void)
{
    struct fixture f;
    initialize(&f, 256);
    assert(zgs_register_page(&f.s, NULL) == ZGS_ERR_INVALID);
    assert(zgs_register_page(NULL, &(struct zgs_page_desc){0}) == ZGS_ERR_INVALID);
    add(&f, 10, 20, 1, false); add(&f, 20, 30, 1, false);
    add(&f, 30, 0, 1, true);
    assert(zgs_find_page(&f.s, 10) && zgs_find_page(&f.s, 30));
    add(&f, 40, 50, 1, false); add(&f, 50, 60, 1, false);
    struct zgs_page_desc cycle = {
        .page_id = 60, .parent_page_id = 40, .compressed_bytes = 1,
        .uncompressed_vram_bytes = 1, .center = {0}, .screen_error_metric = 1
    };
    assert(zgs_register_page(&f.s, &cycle) == ZGS_ERR_CYCLE);
    cycle.page_id = 61; cycle.parent_page_id = 61;
    assert(zgs_register_page(&f.s, &cycle) == ZGS_ERR_INVALID);
    cycle.page_id = 10; cycle.parent_page_id = 0;
    assert(zgs_register_page(&f.s, &cycle) == ZGS_ERR_DUPLICATE);
    cycle.page_id = 62; cycle.screen_error_metric = NAN;
    assert(zgs_register_page(&f.s, &cycle) == ZGS_ERR_INVALID);
    size_t capacity = f.s.page_capacity;
    f.s.page_capacity = f.s.page_count;
    cycle.page_id = 62; cycle.screen_error_metric = 1;
    assert(zgs_register_page(&f.s, &cycle) == ZGS_ERR_CAPACITY);
    f.s.page_capacity = capacity;
}
static void initialization_guards(void)
{
    struct fixture f;
    initialize(&f, 128);
    struct zgs_callbacks *cb = &f.s.callbacks;
    assert(zgs_streamer_init(NULL, f.pages, 2, f.jobs, 2, 128, cb) == ZGS_ERR_INVALID);
    assert(zgs_streamer_init(&f.s, NULL, 2, f.jobs, 2, 128, cb) == ZGS_ERR_INVALID);
    assert(zgs_streamer_init(&f.s, f.pages, 2, f.jobs, 2, 0, cb) == ZGS_ERR_INVALID);
    assert(zgs_streamer_init(&f.s, f.pages, 2, f.jobs, 2, 128, NULL) == ZGS_ERR_INVALID);
    struct zgs_streamer other;
    assert(zgs_streamer_init(&other, f.pages, SIZE_MAX, f.jobs, 1, 128, cb) ==
           ZGS_ERR_OVERFLOW);
    union { struct zgs_page page[1]; struct zgs_job job[1]; } alias;
    memset(&alias, 0, sizeof(alias));
    alias.job[0].compressed = f.compressed[0];
    alias.job[0].uncompressed = f.uncompressed[0];
    alias.job[0].compressed_capacity = alias.job[0].uncompressed_capacity = BYTES;
    assert(zgs_streamer_init(&other, alias.page, 1, alias.job, 1, 128, cb) ==
           ZGS_ERR_ALIAS);
    struct fixture overlap;
    prepare(&overlap);
    overlap.jobs[0].uncompressed = overlap.jobs[0].compressed;
    assert(zgs_streamer_init(&overlap.s, overlap.pages, 2, overlap.jobs, JOBS, 128,
                             cb) == ZGS_ERR_ALIAS);
}
static void capacity_overflow_and_digest(void)
{
    struct fixture f, g;
    initialize(&f, 128); initialize(&g, 128);
    add(&f, 1, 0, 5, true); add(&f, 2, 1, 2, false); add(&f, 3, 1, 3, false);
    add(&g, 3, 1, 3, false); add(&g, 1, 0, 5, true); add(&g, 2, 1, 2, false);
    assert(zgs_update_view(&f.s, &(struct zgs_view){.projection_scale = 10}) == ZGS_OK);
    assert(zgs_update_view(&g.s, &(struct zgs_view){.projection_scale = 10}) == ZGS_OK);
    assert(zgs_residency_digest(&f.s) == zgs_residency_digest(&g.s));
    assert(zgs_residency_digest(&f.s) == zgs_residency_digest(&f.s));
    assert(zgs_residency_digest(NULL) == 0);
    size_t count;
    assert(zgs_select_pages(&f.s, (uint64_t *)f.pages, 16, &count) == ZGS_ERR_ALIAS);
    finish_load(&f, 1);
    assert(zgs_request_page(&f.s, 2) == ZGS_OK);
    assert(zgs_request_page(&f.s, 3) == ZGS_OK);
    assert(zgs_request_page(&f.s, 2) == ZGS_ERR_STATE);
    assert(zgs_request_page(&f.s, 99) == ZGS_ERR_NOT_FOUND);
    assert(zgs_request_page(&f.s, 0) == ZGS_ERR_INVALID);
    struct zgs_view bad = view(0, DBL_MAX);
    bad.prediction_seconds = DBL_MAX;
    assert(zgs_update_view(&f.s, &bad) == ZGS_ERR_OVERFLOW);
    assert(zgs_pump(&f.s, 0, f.s.completed_fence) == ZGS_OK);
    f.s.frame = UINT64_MAX;
    reject_future_fence(&f);
    assert(zgs_pump(&f.s, BYTES, f.s.completed_fence) == ZGS_ERR_OVERFLOW);
}
static void io_failures(void)
{
    struct fixture f;
    initialize(&f, 128); add(&f, 1, 0, 1, true);
    f.fail_read = true;
    size_t started;
    assert(zgs_schedule(&f.s, JOBS, &started) == ZGS_OK && started == 0);
    assert(f.reads == 1);
    assert(zgs_request_page(&f.s, 1) == ZGS_ERR_IO);
    assert(zgs_find_page(&f.s, 1)->state == ZGS_PAGE_MISSING);
    f.fail_read = false; f.fail_decode = true;
    assert(zgs_request_page(&f.s, 1) == ZGS_OK);
    assert(zgs_pump(&f.s, BYTES, 0) == ZGS_OK);
    assert(zgs_pump(&f.s, BYTES, 0) == ZGS_ERR_IO);
    assert(f.s.active_vram_bytes == 0);
    f.fail_decode = false; f.fail_upload = true;
    assert(zgs_request_page(&f.s, 1) == ZGS_OK);
    assert(zgs_pump(&f.s, BYTES, 0) == ZGS_OK);
    assert(zgs_pump(&f.s, BYTES, 0) == ZGS_ERR_IO);
    assert(zgs_find_page(&f.s, 1)->state == ZGS_PAGE_MISSING);
    assert(f.s.active_vram_bytes == 0);
}
static void schedule_skips_blocked_pages(void)
{
    struct fixture f;
    initialize(&f, 2 * BYTES);
    reject_future_fence(&f);
    add_full(&f, 1, 0, 50, 3 * BYTES, false);
    add_full(&f, 2, 0, 40, BYTES + 1, false);
    add(&f, 3, 0, 30, false);
    add(&f, 4, 0, 20, false);
    add(&f, 5, 0, 10, false);
    struct zgs_view v = view(0, 0);
    assert(zgs_update_view(&f.s, &v) == ZGS_OK);
    f.failed_id = 3;
    size_t started;
    assert(zgs_schedule(&f.s, 2, &started) == ZGS_OK);
    assert(started == 2 && f.reads == 3);
    for (uint64_t id = 1; id <= 3; ++id)
        assert(zgs_find_page(&f.s, id)->state == ZGS_PAGE_MISSING);
    assert(zgs_find_page(&f.s, 4)->state == ZGS_PAGE_READING);
    assert(zgs_find_page(&f.s, 5)->state == ZGS_PAGE_READING);
    assert(zgs_pump(&f.s, BYTES, 0) == ZGS_OK);
    assert(zgs_pump(&f.s, BYTES, 0) == ZGS_OK);
    assert(f.uploads == 1 && f.s.uploaded_last_frame == BYTES);
    check_invariants(&f);
}
static void schedule_byte_limits(void)
{
    struct fixture f;
    initialize(&f, BYTES + BYTES / 2);
    add(&f, 1, 0, 50, true);
    add(&f, 2, 1, 40, false);
    add_full(&f, 3, 1, 30, BYTES / 2, false);
    add_full(&f, 4, 1, 20, BYTES / 2, false);
    finish_load(&f, 1);
    struct zgs_view v = view(0, 0);
    assert(zgs_update_view(&f.s, &v) == ZGS_OK);
    size_t started;
    assert(zgs_schedule(&f.s, JOBS, &started) == ZGS_OK && started == 1);
    assert(zgs_find_page(&f.s, 3)->state == ZGS_PAGE_READING);
    assert(zgs_set_vram_budget(&f.s, 3 * BYTES) == ZGS_OK);
    assert(zgs_schedule_budgeted(&f.s, JOBS, BYTES / 2, &started) == ZGS_OK);
    assert(started == 1 && zgs_find_page(&f.s, 4)->state == ZGS_PAGE_READING);
    assert(zgs_find_page(&f.s, 2)->state == ZGS_PAGE_MISSING);
}
static void schedule_reclaimable_subtree(void)
{
    struct fixture f;
    initialize(&f, BYTES);
    add_full(&f, 1, 0, 10, BYTES / 2, false);
    add_full(&f, 2, 1, 20, BYTES / 2, false);
    finish_load(&f, 1);
    finish_load(&f, 2);
    add(&f, 3, 0, 30, false);
    size_t started;
    assert(zgs_schedule(&f.s, 1, &started) == ZGS_OK && started == 1);
    for (unsigned i = 0; i < 5; ++i) {
        assert(zgs_pump(&f.s, BYTES, f.s.next_fence - 1) == ZGS_OK);
        check_invariants(&f);
    }
    assert(f.releases == 2 && zgs_find_page(&f.s, 3)->state == ZGS_PAGE_RESIDENT);
}
int main(void)
{
    priority_and_selection();
    fly_through();
    fences_and_budget();
    schedule_skips_blocked_pages();
    schedule_byte_limits();
    schedule_reclaimable_subtree();
    cycle_and_registration_guards();
    initialization_guards();
    capacity_overflow_and_digest();
    io_failures();
    assert(!strcmp(zgs_status_string(ZGS_ERR_CYCLE), "cycle"));
    assert(!strcmp(zgs_status_string((enum zgs_status)99), "unknown"));
    assert(printf("zgeomstream tests: ok\n") > 0);
    return 0;
}
