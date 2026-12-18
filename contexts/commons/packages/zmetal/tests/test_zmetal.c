/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "../app/frame.h"

#undef NDEBUG
#include <assert.h>
#include <math.h>
#include <string.h>

static void test_storage(void)
{
    zmt_storage_request stream = { .cpu_access = true, .gpu_access = true };
    zmt_storage_plan plan;
    assert(zmt_plan_storage(&frame_device, stream, &plan) == ZMT_OK);
    assert(plan.mode == ZMT_SHARED && !plan.staged_blit);
    const zmt_device discrete = {0};
    assert(zmt_plan_storage(&discrete, stream, &plan) == ZMT_OK);
    assert(plan.mode == ZMT_PRIVATE && plan.staged_blit);
    assert(zmt_plan_storage(NULL, stream, &plan) == ZMT_INVALID);
    assert(zmt_plan_storage(&discrete, stream, NULL) == ZMT_INVALID);
    assert(plan.mode == ZMT_PRIVATE && plan.staged_blit);
    zmt_storage_request tile = { .gpu_access = true, .transient_attachment = true,
                                 .tile_bytes = 65536 };
    assert(zmt_plan_storage(&frame_device, tile, &plan) == ZMT_OK);
    assert(plan.mode == ZMT_MEMORYLESS && !plan.staged_blit);
    ++tile.tile_bytes;
    assert(zmt_plan_storage(&frame_device, tile, &plan) == ZMT_OK);
    assert(plan.mode == ZMT_PRIVATE && !plan.staged_blit);
}

static void test_spill(void)
{
    zmt_device device = frame_device;
    device.tile_budget = 32768;
    zmt_attachment_plan plans[FRAME_ATTACHMENTS];
    zmt_pass_plan stats;
    assert(zmt_plan_render_pass(&device, 1920, 1080, frame_attachments, FRAME_ATTACHMENTS,
                                plans, &stats) == ZMT_OK);
    assert(stats.tile_bytes == 32768);
    assert(stats.dram_saved == UINT64_C(132710400));
    assert(plans[0].storage == ZMT_MEMORYLESS && plans[0].store == ZMT_RESOLVE);
    assert(plans[1].storage == ZMT_PRIVATE && plans[1].load == ZMT_LOAD);
    assert(plans[2].storage == ZMT_PRIVATE && plans[2].store == ZMT_STORE);
    assert(plans[3].storage == ZMT_PRIVATE);
}

static void test_bad_render_pass(void)
{
    zmt_attachment_plan plans[FRAME_ATTACHMENTS] = {0};
    zmt_pass_plan stats = { .dram_saved = 33 };
    zmt_device device = frame_device;
    device.tile_width = UINT32_MAX;
    device.tile_height = UINT32_MAX;
    assert(zmt_plan_render_pass(&device, 1920, 1080, frame_attachments, FRAME_ATTACHMENTS,
                                plans, &stats) == ZMT_INVALID);
    assert(zmt_plan_render_pass(&frame_device, UINT32_MAX, UINT32_MAX, frame_attachments,
                                FRAME_ATTACHMENTS, plans, &stats) == ZMT_INVALID);
    assert(zmt_plan_render_pass(&frame_device, 0, 1, frame_attachments, FRAME_ATTACHMENTS,
                                plans, &stats) == ZMT_INVALID);
    assert(zmt_plan_render_pass(&frame_device, 1, 1, NULL, FRAME_ATTACHMENTS,
                                plans, &stats) == ZMT_INVALID);
    zmt_attachment wrong_samples[] = { frame_attachments[0], frame_attachments[1] };
    wrong_samples[1].samples = 2;
    assert(zmt_plan_render_pass(&frame_device, 8, 8, wrong_samples, 2,
                                plans, &stats) == ZMT_INVALID);
    assert(stats.dram_saved == 33 && stats.tile_bytes == 0);
    assert(plans[0].storage == ZMT_SHARED && plans[0].tile_bytes == 0);
}

static void test_residency(void)
{
    enum { CAPACITY = 524288 };
    static zmt_resident slots[CAPACITY];
    static zmt_descriptor descriptors[CAPACITY];
    zmt_residency_set set;
    zmt_argbuf table;
    assert(zmt_residency_init(&set, slots, CAPACITY) == ZMT_OK);
    assert(zmt_argbuf_init(&table, descriptors, CAPACITY) == ZMT_OK);
    zmt_resource_ref last = { CAPACITY - 1, 1, ZMT_ACCELERATION };
    assert(zmt_argbuf_set(&table, last.id, &set, last) == ZMT_STALE);
    for (uint32_t i = 0; i < CAPACITY; ++i) {
        zmt_resource_ref ref = { i, 1, (zmt_resource_kind)(ZMT_BUFFER + i % 4) };
        assert(zmt_residency_register(&set, ref, 1 + (uint64_t)i) == ZMT_OK);
        assert(zmt_argbuf_set(&table, i, &set, ref) == ZMT_OK);
    }
    assert(table.count == CAPACITY && set.count == CAPACITY);
    assert(zmt_argbuf_validate(&table, &set) == ZMT_OK);
    assert(zmt_argbuf_set(&table, CAPACITY, &set, last) == ZMT_FULL);
    assert(zmt_residency_unregister(&set, last) == ZMT_OK);
    assert(zmt_argbuf_validate(&table, &set) == ZMT_STALE);
    assert(zmt_residency_register(&set, last, 700) == ZMT_STALE);
    assert(descriptors[last.id].token == CAPACITY && descriptors[last.id].ref.generation == 1);
    ++last.generation;
    assert(zmt_residency_register(&set, last, 700) == ZMT_OK);
    assert(zmt_argbuf_validate(&table, &set) == ZMT_STALE);
    assert(zmt_argbuf_set(&table, last.id, &set, last) == ZMT_OK);
    assert(zmt_argbuf_validate(&table, &set) == ZMT_OK);
    assert(zmt_argbuf_set(&table, last.id, NULL, last) == ZMT_INVALID);
    assert(zmt_argbuf_init(&table, descriptors, 0) == ZMT_INVALID);
    assert(table.count == CAPACITY && descriptors[last.id].token == 700);
}

static void test_icb(void)
{
    unsigned char stream[3 * ZMT_ICB_STRIDE];
    zmt_icb icb;
    assert(frame_commands(&icb, stream, sizeof stream));
    assert(stream[0] == ZMT_DRAW && stream[4] == 3);
    assert(stream[ZMT_ICB_STRIDE] == ZMT_DRAW_INDEXED);
    assert(stream[2 * ZMT_ICB_STRIDE] == ZMT_DRAW_MESH_THREADGROUPS);
    assert(memcmp(stream + 8, frame_draw, sizeof frame_draw) == 0);
    assert(memcmp(stream + ZMT_ICB_STRIDE + 8, frame_indexed, sizeof frame_indexed) == 0);
    assert(stream[2 * ZMT_ICB_STRIDE + 8] == 4 && stream[2 * ZMT_ICB_STRIDE + 32] == 32);
    unsigned char snapshot[sizeof stream];
    memcpy(snapshot, stream, sizeof stream);
    assert(zmt_icb_encode_draw(&icb, frame_indexed, sizeof frame_indexed) == ZMT_INVALID);
    assert(zmt_icb_encode_indexed(&icb, frame_draw, sizeof frame_draw) == ZMT_INVALID);
    assert(zmt_icb_encode_draw(&icb, stream + 8, ZMT_DRAW_BYTES) == ZMT_INVALID);
    assert(zmt_icb_encode_draw(&icb, frame_draw, sizeof frame_draw) == ZMT_FULL);
    assert(zmt_icb_encode_mesh(&icb, (zmt_mesh_dispatch){0}, frame_mesh_limits) == ZMT_INVALID);
    assert(zmt_icb_compact(&icb, (zmt_icb_range[]){ {0, 2}, {1, 1} }, 2) == ZMT_INVALID);
    assert(zmt_icb_compact(&icb, (zmt_icb_range[]){ {SIZE_MAX, 1} }, 1) == ZMT_INVALID);
    assert(icb.count == 3 && memcmp(snapshot, stream, sizeof stream) == 0);
    assert(zmt_icb_compact(&icb, (zmt_icb_range[]){ {0, 1}, {2, 1} }, 2) == ZMT_OK);
    assert(icb.count == 2 && stream[ZMT_ICB_STRIDE] == ZMT_DRAW_MESH_THREADGROUPS);
    assert(!memcmp(stream + 2 * ZMT_ICB_STRIDE, (unsigned char[ZMT_ICB_STRIDE]){0}, ZMT_ICB_STRIDE));
}

static void test_bad_icb(void)
{
    unsigned char stream[ZMT_ICB_STRIDE];
    zmt_icb icb;
    memset(stream, 91, sizeof stream);
    assert(zmt_icb_init(&icb, stream, sizeof stream - 1, 0) == ZMT_INVALID);
    assert(zmt_icb_init(&icb, stream, sizeof stream, 8) == ZMT_INVALID);
    assert(zmt_icb_init(&icb, stream, sizeof stream, 0) == ZMT_OK);
    assert(zmt_icb_set_depth_bias(&icb, 0.5, -2.0, 0.25) == ZMT_OK);
    assert(zmt_icb_set_depth_bias(&icb, NAN, 0, 0) == ZMT_INVALID);
    assert(zmt_icb_set_depth_bias(&icb, 0, INFINITY, 0) == ZMT_INVALID);
    assert(zmt_icb_set_depth_bias(&icb, 0, 0, -32769.0) == ZMT_INVALID);
    assert(icb.depth_bias_q16[0] == 32768 && icb.depth_bias_q16[1] == -131072);
    const unsigned char overrun[ZMT_DRAW_BYTES] = { 2, 0, 0, 0, 1, 0, 0, 0, 255, 255, 255, 255 };
    assert(zmt_icb_encode_draw(&icb, overrun, sizeof overrun) == ZMT_INVALID);
    assert(zmt_icb_encode_draw(&icb, NULL, ZMT_DRAW_BYTES) == ZMT_INVALID);
    assert(icb.count == 0 && stream[0] == 91);
}

static void assert_acyclic(const zmt_sync *edges, size_t count)
{
    unsigned indegree[FRAME_PASSES] = {0};
    bool processed[FRAME_PASSES] = {0};
    for (size_t i = 0; i < count; ++i) {
        assert(edges[i].update_pass < edges[i].wait_pass && edges[i].wait_pass < FRAME_PASSES);
        ++indegree[edges[i].wait_pass];
    }
    for (size_t pass = 0; pass < FRAME_PASSES; ++pass) {
        size_t next = FRAME_PASSES;
        for (size_t i = 0; i < FRAME_PASSES; ++i) {
            if (!processed[i] && !indegree[i])
                next = i;
        }
        assert(next < FRAME_PASSES);
        processed[next] = true;
        for (size_t i = 0; i < count; ++i) {
            if (edges[i].update_pass == next)
                --indegree[edges[i].wait_pass];
        }
    }
}

static void test_frame(void)
{
    frame_result frame;
    assert(build_frame(&frame));
    assert(frame.render.tile_bytes == 65536);
    assert(frame.render.private_dram_bytes == UINT64_C(348364800));
    assert(frame.render.planned_dram_bytes == UINT64_C(82944000));
    assert(frame.render.dram_saved == UINT64_C(265420800));
    assert(frame.render.dram_saved * 100 >= frame.render.private_dram_bytes * 60);
    for (size_t i = 0; i < 3; ++i) {
        assert(frame.attachments[i].storage == ZMT_MEMORYLESS);
        assert(frame.attachments[i].load == ZMT_LOAD_DONT_CARE);
    }
    assert(frame.attachments[0].store == ZMT_RESOLVE);
    assert(frame.attachments[1].store == ZMT_STORE_DONT_CARE);
    assert(frame.attachments[2].store == ZMT_STORE_DONT_CARE);
    assert(frame.attachments[3].storage == ZMT_PRIVATE);
    assert(frame.heap.private_bytes == 6291456 && frame.heap.peak_bytes == 2097152);
    assert(frame.heap.saved_bytes == 4194304 && frame.heap.reduction_basis_points == 6666);
    assert(frame.heap.reduction_basis_points >= 4000);
    for (size_t i = 0; i < FRAME_PASSES; ++i)
        assert(frame.placements[i].offset == 0 && frame.placements[i].first == i);
    assert(frame.placements[5].offset == 1048576);
    assert(frame.sync_count == 4);
    for (size_t i = 0; i < frame.sync_count; ++i) {
        zmt_sync edge = frame.sync[i];
        assert(edge.update_pass == i && edge.wait_pass == i + 1);
        assert(edge.kind == (i % 2 == 0 ? ZMT_FENCE : ZMT_EVENT));
        assert(edge.value == (i % 2 == 0 ? 0 : i + 1));
    }
    assert_acyclic(frame.sync, frame.sync_count);
    assert(frame.digest == UINT64_C(0xb6e59befad912672));
}

static void test_fences(void)
{
    const zmt_access accesses[] = {
        {0, 0, true}, {1, 0, false}, {2, 0, false}, {3, 0, true}, {4, 0, false},
    };
    const uint32_t from[] = {0, 0, 1, 2, 3}, to[] = {1, 2, 3, 3, 4};
    unsigned char scratch[25];
    zmt_sync edges[5] = { { .value = 99 } };
    size_t count = 43;
    assert(zmt_fence_solve(frame_passes, 5, accesses, 5, 1, NULL, scratch, sizeof scratch,
                           edges, 4, &count) == ZMT_FULL);
    assert(edges[0].value == 99 && count == 43);
    assert(zmt_fence_solve(frame_passes, 5, accesses, 5, 1, NULL, scratch, sizeof scratch - 1,
                           edges, 5, &count) == ZMT_INVALID);
    assert(zmt_fence_solve(frame_passes, 5, accesses, 5, 1, NULL, (unsigned char *)edges,
                           sizeof edges, edges, 5, &count) == ZMT_INVALID);
    assert(edges[0].value == 99 && count == 43);
    assert(zmt_fence_solve(frame_passes, 5, accesses, 5, 1, NULL, scratch, sizeof scratch,
                           edges, 5, &count) == ZMT_OK);
    assert(count == 5);
    for (size_t i = 0; i < count; ++i)
        assert(edges[i].update_pass == from[i] && edges[i].wait_pass == to[i]);
    assert_acyclic(edges, count);
}

static void test_bad_heap(void)
{
    const zmt_heap_resource resources[] = { { UINT64_MAX, 1 }, { 1, 4096 } };
    zmt_placement placements[2] = { { .offset = 17 } };
    zmt_heap_stats stats = { .saved_bytes = 5 };
    assert(zmt_heap_plan(resources, 2, frame_accesses, 2, FRAME_PASSES, placements, &stats) == ZMT_INVALID);
    assert(zmt_heap_plan(frame_resources, 2, frame_accesses, 1, FRAME_PASSES, placements, &stats) == ZMT_INVALID);
    assert(zmt_heap_plan(frame_resources, 2, frame_accesses, 2, FRAME_PASSES, NULL, &stats) == ZMT_INVALID);
    assert(placements[0].offset == 17 && placements[1].offset == 0 && stats.saved_bytes == 5);
}

static void test_archive(void)
{
    zmt_archive archive;
    zmt_archive_entry entries[2];
    unsigned char arena[32];
    const char key[] = "pipe", unknown[] = "other";
    const unsigned char normal[] = {1, 2, 3}, fast[] = {4, 5};
    zmt_binary output = { .size = 77 };
    assert(zmt_archive_init(&archive, 7, entries, 2, arena, sizeof arena) == ZMT_OK);
    assert(zmt_archive_insert(&archive, 7, false, key, sizeof key, normal, sizeof normal) == ZMT_OK);
    assert(zmt_archive_insert(&archive, 7, true, key, sizeof key, fast, sizeof fast) == ZMT_OK);
    assert(zmt_archive_insert(&archive, 7, true, key, sizeof key, fast, sizeof fast) == ZMT_OK);
    assert(zmt_archive_insert(&archive, 7, false, key, sizeof key, fast, sizeof fast) == ZMT_INVALID);
    assert(zmt_archive_insert(&archive, 7, false, unknown, sizeof unknown, fast, sizeof fast) == ZMT_FULL);
    assert(zmt_archive_lookup(&archive, 6, false, key, sizeof key, &output) == ZMT_STALE);
    assert(output.size == 77 && archive.count == 2 && !archive.hits && !archive.misses);
    assert(zmt_archive_lookup(&archive, 7, false, key, sizeof key, &output) == ZMT_OK);
    assert(output.size == sizeof normal && memcmp(output.data, normal, output.size) == 0);
    assert(zmt_archive_lookup(&archive, 7, true, key, sizeof key, &output) == ZMT_OK);
    assert(output.size == sizeof fast && memcmp(output.data, fast, output.size) == 0);
    assert(zmt_archive_lookup(&archive, 7, true, unknown, sizeof unknown, &output) == ZMT_MISS);
    assert(output.size == sizeof fast && archive.hits == 2 && archive.misses == 1);
    assert(zmt_archive_insert(&archive, 7, false, arena, 1, normal, sizeof normal) == ZMT_INVALID);
    assert(zmt_archive_reset(&archive, 8) == ZMT_OK);
    assert(zmt_archive_lookup(&archive, 8, false, key, sizeof key, &output) == ZMT_MISS);
    assert(zmt_archive_lookup(&archive, 7, true, key, sizeof key, &output) == ZMT_STALE);
    assert(!archive.count && !archive.used && !archive.hits && archive.misses == 1);
}

int main(void)
{
    test_storage();
    test_spill();
    test_bad_render_pass();
    test_residency();
    test_icb();
    test_bad_icb();
    test_frame();
    test_fences();
    test_bad_heap();
    test_archive();
    return 0;
}
