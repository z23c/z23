/* SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "ztexstream/ztexstream.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    zts_manager manager;
    zts_texture textures[4];
    zts_mip mips[12];
    zts_ticket tickets[8];
    zts_upload uploads[8];
    size_t count;
} fixture;

static void setup(fixture *f, uint64_t budget, uint64_t ring, uint64_t cap)
{
    memset(f, 0, sizeof *f);
    zts_config config = {budget, ring, cap};
    assert(ztexstream_init(&f->manager, config, f->textures, 4,
                           f->mips, 12, f->tickets, 8) == ZTS_OK);
}

static void add(fixture *f, uint32_t id, const uint64_t *bytes,
                uint32_t count, uint32_t pinned)
{
    zts_texture_desc desc = {id, 1u << (count - 1), 1u << (count - 1),
                             count, pinned, bytes};
    assert(ztexstream_register(&f->manager, &desc) == ZTS_OK);
}

static size_t step(fixture *f, uint64_t fence,
                   const zts_feedback *feedback, size_t feedback_count)
{
    zts_manager *m = &f->manager;
    uint64_t frame = m->frame + 1;
    if (feedback_count)
        assert(ztexstream_feedback(m, frame, feedback, feedback_count) == ZTS_OK);
    assert(ztexstream_tick(m, frame, fence, f->uploads, 8, &f->count) == ZTS_OK);
    assert(m->active_vram_bytes <= m->config.vram_budget_bytes);
    uint64_t bytes = 0;
    for (size_t i = 0; i < f->count; ++i) bytes += f->uploads[i].bytes;
    assert(bytes <= m->config.max_upload_bytes_per_frame);
    return f->count;
}

static bool resident(fixture *f, uint32_t id, uint32_t mip)
{
    const zts_mip *entry = ztexstream_mip(&f->manager, id, mip);
    assert(entry);
    return entry->resident;
}

static void progressive(void)
{
    fixture f;
    const uint64_t bytes[] = {6, 4, 2};
    setup(&f, 64, 16, 8);
    add(&f, 10, bytes, 3, 1);
    add(&f, 20, bytes, 3, 1);
    assert(resident(&f, 10, 2) && resident(&f, 20, 2));
    const zts_feedback both[] = {{10, 0, 400}, {20, 0, 900}};
    assert(step(&f, 0, both, 2) == 2);
    assert(f.uploads[0].texture_id == 20 && f.uploads[0].mip == 1);
    assert(f.uploads[1].texture_id == 10 && f.uploads[1].mip == 1);
    assert(f.uploads[0].bytes + f.uploads[1].bytes == 8);
    assert(!resident(&f, 20, 1) && ztexstream_mip(&f.manager, 20, 1)->uploading);
    assert(step(&f, 2, both, 2) == 1);
    assert(f.uploads[0].texture_id == 20 && f.uploads[0].mip == 0);
    assert(f.uploads[0].bytes == 6 && f.manager.staging_used_bytes == 6);
    assert(resident(&f, 20, 1) && resident(&f, 10, 1));
    assert(step(&f, 3, both, 2) == 1);
    assert(f.uploads[0].texture_id == 10 && f.uploads[0].mip == 0);
    assert(step(&f, 4, NULL, 0) == 0);
    for (uint32_t id = 10; id <= 20; id += 10)
        for (uint32_t mip = 0; mip < 3; ++mip) assert(resident(&f, id, mip));
    assert(f.manager.active_vram_bytes == 24);
}

static uint64_t eviction_once(void)
{
    fixture f;
    const uint64_t bytes[] = {8, 4, 2};
    setup(&f, 30, 16, 8);
    for (uint32_t id = 1; id <= 3; ++id) add(&f, id, bytes, 3, 1);
    zts_feedback view = {1, 0, 1000};
    assert(step(&f, 0, &view, 1) == 1);
    assert(step(&f, 1, &view, 1) == 1);
    view.texture_id = 2;
    assert(step(&f, 2, &view, 1) == 1);
    assert(step(&f, 3, &view, 1) == 1);
    assert(f.manager.active_vram_bytes == 30);
    view.texture_id = 3;
    assert(step(&f, 4, &view, 1) == 1);
    assert(!resident(&f, 1, 0) && resident(&f, 1, 1));
    assert(resident(&f, 2, 0));
    assert(f.manager.active_vram_bytes == 26);
    assert(step(&f, 5, &view, 1) == 1);
    assert(!resident(&f, 1, 1) && resident(&f, 2, 0));
    assert(resident(&f, 3, 1) && !resident(&f, 3, 0));
    for (uint32_t id = 1; id <= 3; ++id) {
        assert(resident(&f, id, 2));
        assert(ztexstream_mip(&f.manager, id, 2)->pinned);
    }
    assert(f.manager.active_vram_bytes == 30);
    return ztexstream_digest(&f.manager);
}

static void eviction(void)
{
    uint64_t first = eviction_once();
    assert(first != 0 && eviction_once() == first);
}

static void insufficient_eviction(void)
{
    fixture f;
    const uint64_t small[] = {4, 1};
    const uint64_t large[] = {8, 2};
    setup(&f, 12, 16, 8);
    add(&f, 1, small, 2, 1);
    add(&f, 2, small, 2, 1);
    add(&f, 3, large, 2, 1);
    const zts_feedback views[] = {{1, 0, 100}, {2, 0, 80}, {3, 0, 60}};
    assert(step(&f, 0, views, 2) == 2);
    assert(f.uploads[0].texture_id == 1);
    assert(step(&f, 1, NULL, 0) == 0);
    assert(resident(&f, 1, 0));
    assert(ztexstream_mip(&f.manager, 2, 0)->uploading);
    assert(step(&f, 1, views + 2, 1) == 0);
    assert(resident(&f, 1, 0));
    assert(f.manager.resident_vram_bytes == 8);
    assert(f.manager.inflight_vram_bytes == 4);
    assert(f.manager.active_vram_bytes == 12);
    assert(step(&f, 2, views + 2, 1) == 1);
    assert(f.uploads[0].texture_id == 3);
}

static void blocked_upload(void)
{
    fixture f;
    const uint64_t large[] = {8, 1};
    zts_texture_desc desc = {2, 2, 2, 2, 1, large};
    setup(&f, 16, 7, 16);
    assert(ztexstream_register(&f.manager, &desc) == ZTS_BUDGET);
    setup(&f, 7, 16, 16);
    assert(ztexstream_register(&f.manager, &desc) == ZTS_BUDGET);
    setup(&f, 16, 16, 7);
    assert(ztexstream_register(&f.manager, &desc) == ZTS_BUDGET);

    setup(&f, 11, 16, 16);
    add(&f, 1, (const uint64_t[]){5, 1}, 2, 1);
    add(&f, 2, large, 2, 1);
    add(&f, 3, (const uint64_t[]){3, 1}, 2, 1);
    const zts_feedback views[] = {{1, 0, 300}, {2, 0, 200}, {3, 0, 100}};
    assert(step(&f, 0, views, 1) == 1);
    /* Three pinned bytes and five in flight leave room only for texture 3. */
    assert(step(&f, 0, views + 1, 2) == 1);
    assert(f.uploads[0].texture_id == 3 && f.uploads[0].fence == 2);
    assert(f.manager.inflight_vram_bytes == 8 && f.manager.active_vram_bytes == 11);
    assert(step(&f, 2, NULL, 0) == 0 && resident(&f, 3, 0));
    assert(step(&f, 2, views + 1, 1) == 1);
    assert(f.uploads[0].texture_id == 2);
}

static void low_coverage(void)
{
    fixture f;
    const uint64_t bytes[] = {4, 1};
    setup(&f, 5, 4, 4);
    add(&f, 1, bytes, 2, 1);
    const zts_feedback view = {1, 0, 1};
    assert(step(&f, 0, &view, 1) == 1);
    assert(step(&f, 1, &view, 1) == 0);
    assert(ztexstream_texture(&f.manager, 1)->smoothed_coverage == 1);
    assert(step(&f, 1, NULL, 0) == 0);
    assert(ztexstream_texture(&f.manager, 1)->smoothed_coverage == 0);
}

static void fences(void)
{
    fixture f;
    const uint64_t bytes[] = {6, 4, 2};
    setup(&f, 10, 8, 8);
    add(&f, 1, bytes, 3, 1);
    add(&f, 2, bytes, 3, 1);
    zts_feedback view = {1, 0, 1000};
    assert(step(&f, 0, &view, 1) == 1);
    view.texture_id = 2;
    assert(step(&f, 0, &view, 1) == 0);
    assert(f.manager.ticket_count == 1 && f.manager.active_vram_bytes == 8);
    assert(ztexstream_mip(&f.manager, 1, 1)->uploading);
    assert(!resident(&f, 1, 1));
    assert(step(&f, 1, &view, 1) == 1);
    assert(!resident(&f, 1, 1) && !ztexstream_mip(&f.manager, 1, 1)->uploading);
    assert(ztexstream_mip(&f.manager, 2, 1)->uploading);
    assert(f.manager.ticket_count == 1);
}

static void staging_wrap(void)
{
    fixture f;
    const uint64_t bytes[] = {6, 4, 2};
    setup(&f, 64, 10, 8);
    for (uint32_t id = 1; id <= 3; ++id) add(&f, id, bytes, 3, 1);
    const zts_feedback views[] = {{1, 0, 900}, {2, 0, 800}, {3, 0, 700}};
    assert(step(&f, 0, views, 3) == 2);
    assert(f.uploads[0].offset == 0 && f.uploads[1].offset == 4);
    assert(f.manager.staging_used_bytes == 8 && f.manager.ticket_count == 2);
    assert(step(&f, 1, views + 2, 1) == 1);
    assert(f.uploads[0].texture_id == 3 && f.uploads[0].offset == 0);
    assert(f.manager.staging_head_offset == 4 && f.manager.staging_tail_offset == 4);
    assert(f.manager.staging_used_bytes == 10 && f.manager.ticket_count == 2);
    assert(step(&f, 2, NULL, 0) == 0);
    assert(resident(&f, 2, 1) && !resident(&f, 3, 1));
    assert(f.manager.staging_head_offset == 8 && f.manager.staging_used_bytes == 6);
    assert(step(&f, 3, NULL, 0) == 0);
    assert(resident(&f, 3, 1) && f.manager.ticket_count == 0);
    assert(f.manager.staging_used_bytes == 0 && f.manager.staging_head_offset == 0);
}

static void hysteresis(void)
{
    fixture f;
    const uint64_t bytes[] = {1, 1, 1, 1};
    setup(&f, 4, 4, 1);
    add(&f, 7, bytes, 4, 1);
    zts_feedback view = {7, 1, 1000};
    assert(step(&f, 0, &view, 1) == 1);
    assert(ztexstream_texture(&f.manager, 7)->target_mip == 1);
    assert(ztexstream_texture(&f.manager, 7)->smoothed_coverage == 250);
    assert(step(&f, 1, &view, 1) == 1);
    assert(ztexstream_texture(&f.manager, 7)->smoothed_coverage == 438);
    view.mip = 0;
    assert(step(&f, 2, &view, 1) == 0);
    assert(ztexstream_texture(&f.manager, 7)->target_mip == 1);
    assert(!resident(&f, 7, 0));
    view.mip = 1;
    assert(step(&f, 2, &view, 1) == 0);
    view.mip = 0;
    assert(step(&f, 2, &view, 1) == 0);
    assert(ztexstream_texture(&f.manager, 7)->target_mip == 1);
    assert(step(&f, 2, &view, 1) == 1);
    assert(ztexstream_texture(&f.manager, 7)->target_mip == 0);
    assert(f.uploads[0].mip == 0);
}

static uint64_t deterministic(void)
{
    fixture a, b;
    const uint64_t bytes[] = {4, 2};
    setup(&a, 12, 8, 4);
    setup(&b, 12, 8, 4);
    add(&a, 1, bytes, 2, 1);
    add(&a, 2, bytes, 2, 1);
    add(&b, 2, bytes, 2, 1);
    add(&b, 1, bytes, 2, 1);
    zts_feedback view = {2, 0, 800};
    assert(step(&a, 0, &view, 1) == 1);
    assert(step(&b, 0, &view, 1) == 1);
    uint64_t digest = ztexstream_digest(&a.manager);
    assert(digest == ztexstream_digest(&a.manager));
    assert(digest == ztexstream_digest(&b.manager));
    assert(digest == UINT64_C(0x87aad0bf5cd45da5));
    assert(ztexstream_digest(NULL) == 0);
    return digest;
}

static void pinned_budget(void)
{
    fixture f, before;
    const uint64_t sizes[][2] = {{8, 2}, {4, 1}};
    for (unsigned i = 0; i < 2; ++i) {
        setup(&f, 10, 8, 8);
        add(&f, 2, sizes[i], 2, 1);
        zts_texture_desc desc = {1, 2, 2, 2, 1, sizes[1 - i]};
        memcpy(&before, &f, sizeof f);
        assert(ztexstream_register(&f.manager, &desc) == ZTS_BUDGET);
        assert(memcmp(&before, &f, sizeof f) == 0);
    }
}

static void guards(void)
{
    zts_config config = {64, 16, 8};
    zts_manager manager;
    zts_texture textures[2];
    zts_mip mips[4];
    zts_ticket tickets[2];
    assert(ztexstream_init(NULL, config, textures, 2, mips, 4, tickets, 2) == ZTS_INVALID);
    assert(ztexstream_init(&manager, config, textures, 0, mips, 4, tickets, 2) == ZTS_CAPACITY);
    assert(ztexstream_init(&manager, config, textures, 2, (zts_mip *)textures, 4,
                           tickets, 2) == ZTS_INVALID);
    assert(ztexstream_init(&manager, config, textures, 2, mips, 4, tickets, 2) == ZTS_OK);
    const uint64_t bytes[] = {4, 2};
    zts_texture_desc desc = {1, 2, 2, 2, 1, bytes};
    assert(ztexstream_register(&manager, &desc) == ZTS_OK);
    assert(ztexstream_register(&manager, &desc) == ZTS_STATE);
    const uint64_t three[] = {8, 4, 2};
    zts_texture_desc full = {2, 4, 4, 3, 1, three};
    assert(ztexstream_register(&manager, &full) == ZTS_CAPACITY);
    zts_texture_desc bad = {2, 1, 1, 2, 1, bytes};
    assert(ztexstream_register(&manager, &bad) == ZTS_INVALID);
    bad = (zts_texture_desc){2, 2, 2, 2, 1, NULL};
    assert(ztexstream_register(&manager, &bad) == ZTS_INVALID);
    const uint64_t huge[] = {UINT64_MAX, 1};
    bad = (zts_texture_desc){2, 2, 2, 2, 2, huge};
    assert(ztexstream_register(&manager, &bad) == ZTS_OVERFLOW);
    const uint64_t costly[] = {65};
    bad = (zts_texture_desc){2, 1, 1, 1, 1, costly};
    assert(ztexstream_register(&manager, &bad) == ZTS_BUDGET);
    bad = (zts_texture_desc){2, 1, 1, 1, 1, (uint64_t *)mips};
    assert(ztexstream_register(&manager, &bad) == ZTS_INVALID);
    zts_feedback view = {9, 0, 1};
    assert(ztexstream_feedback(&manager, 1, &view, 1) == ZTS_INVALID);
    view.texture_id = 1;
    view.mip = 2;
    assert(ztexstream_feedback(&manager, 1, &view, 1) == ZTS_INVALID);
    assert(ztexstream_feedback(&manager, 1, NULL, 1) == ZTS_INVALID);
    assert(ztexstream_feedback(&manager, 1, (zts_feedback *)textures, 1) == ZTS_INVALID);
    assert(ztexstream_feedback(&manager, 0, &view, 1) == ZTS_STATE);
    zts_upload uploads[2];
    size_t count = 9;
    assert(ztexstream_tick(&manager, 1, 0, uploads, 2, NULL) == ZTS_INVALID);
    assert(ztexstream_tick(&manager, 1, 0, NULL, 2, &count) == ZTS_INVALID);
    assert(ztexstream_tick(&manager, 1, 0, (zts_upload *)tickets, 2, &count) == ZTS_INVALID);
    assert(ztexstream_tick(&manager, 1, 0, uploads, 2,
                           &manager.texture_count) == ZTS_INVALID);
    assert(ztexstream_tick(&manager, 2, 0, uploads, 2, &count) == ZTS_STATE);
    assert(ztexstream_tick(&manager, 1, 1, uploads, 2, &count) == ZTS_STATE);
    assert(ztexstream_tick(&manager, 1, 0, uploads, 2, &count) == ZTS_OK && count == 0);
    assert(ztexstream_tick(&manager, 2, 0, NULL, 0, &count) == ZTS_OK && count == 0);
    assert(!ztexstream_texture(&manager, 9) && !ztexstream_mip(&manager, 1, 2));
    manager.frame = UINT64_MAX;
    assert(ztexstream_feedback(&manager, 0, &view, 1) == ZTS_OVERFLOW);
    assert(ztexstream_tick(&manager, 0, 0, uploads, 2, &count) == ZTS_OVERFLOW);
}

int main(void)
{
    progressive();
    eviction();
    insufficient_eviction();
    blocked_upload();
    low_coverage();
    fences();
    staging_wrap();
    hysteresis();
    pinned_budget();
    guards();
    uint64_t digest = deterministic();
    printf("digest %016" PRIx64 "\n", digest);
    puts("ztexstream passed");
    return 0;
}
