/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "zgpumem/zgpumem.h"

static const zgm_memory_type local_type[] = {{0, ZGM_DEVICE_LOCAL}};

typedef struct {
    zgm_pool pool;
    zgm_node nodes[32];
    zgm_block blocks[3];
    zgm_heap heaps[3];
} fixture;

static zgm_pool *setup(fixture *f, uint32_t nodes, uint32_t blocks,
                       uint64_t budget, uint64_t granularity)
{
    f->heaps[0] = (zgm_heap){.budget = budget};
    assert(zgm_init(&f->pool, f->nodes, nodes, f->blocks, blocks, f->heaps, 1,
                    local_type, 1, granularity, false));
    return &f->pool;
}

static zgm_request request(uint64_t size, uint64_t alignment)
{
    return (zgm_request){
        .size = size, .alignment = alignment, .type_mask = 1,
        .usage = ZGM_GPU_ONLY, .layout = ZGM_LINEAR,
    };
}

static zgm_handle allocate(zgm_pool *pool, uint32_t block, zgm_request req)
{
    zgm_handle handle;
    assert(zgm_allocate_in_block(pool, block, &req, &handle));
    return handle;
}

static zgm_location location(zgm_pool *pool, zgm_handle handle)
{
    zgm_location loc;
    assert(zgm_locate(pool, handle, &loc));
    return loc;
}

static zgm_stats measure(zgm_pool *pool, uint32_t block)
{
    zgm_stats stats;
    assert(zgm_measure(pool, block, &stats));
    return stats;
}

static void split_and_coalesce(void)
{
    fixture f;
    zgm_pool *pool = setup(&f, 32, 1, 1024, 1);
    uint32_t block = zgm_add_block(pool, 0, 1024);
    assert(block);
    zgm_handle first = allocate(pool, block, request(101, 1));
    zgm_handle middle = allocate(pool, block, request(221, 13));
    zgm_handle last = allocate(pool, block, request(698, 1));
    assert(location(pool, first).offset == 0);
    assert(location(pool, middle).offset == 104);
    assert(location(pool, last).offset == 325);

    zgm_stats stats = measure(pool, block);
    assert(stats.block_bytes == 1024 && stats.free_bytes == 4);
    assert(stats.largest_free == 3 && stats.outstanding == 3);
    assert(stats.fragmentation == 0.25);
    assert(zgm_verify_integrity(pool));

    assert(zgm_free(pool, first));
    assert(zgm_free(pool, last));
    stats = measure(pool, block);
    assert(stats.free_bytes == 803 && stats.largest_free == 699);
    assert(!zgm_remove_block(pool, block));
    assert(zgm_free(pool, middle));
    stats = measure(pool, 0);
    assert(stats.free_bytes == 1024 && stats.largest_free == 1024);
    assert(!stats.outstanding && !stats.fragmentation);
    assert(zgm_verify_integrity(pool));

    zgm_handle whole = allocate(pool, block, request(1024, 1));
    assert(!zgm_locate(pool, middle, &(zgm_location){0}));
    assert(!zgm_free(pool, first));
    assert(zgm_free(pool, whole));
    assert(zgm_remove_block(pool, block));
    assert(!measure(pool, 0).block_bytes && zgm_verify_integrity(pool));
}

static void granularity(void)
{
    fixture f;
    zgm_pool *pool = setup(&f, 32, 1, 121, 10);
    uint32_t block = zgm_add_block(pool, 0, 121);
    assert(block);
    zgm_handle linear = allocate(pool, block, request(11, 1));
    zgm_request image_request = request(5, 7);
    image_request.layout = ZGM_NONLINEAR;
    zgm_handle image = allocate(pool, block, image_request);
    zgm_location image_loc = location(pool, image);
    assert(image_loc.offset % 7 == 0 && image_loc.offset / 10 >= 2);
    assert(image_loc.size == 5);

    /* The gap before the image spans part of its page. Only the previous page fits. */
    zgm_handle gap = allocate(pool, block, request(9, 1));
    assert(location(pool, gap).offset == 11);
    zgm_handle after = allocate(pool, block, request(1, 1));
    assert(location(pool, after).offset / 10 >
           (image_loc.offset + image_loc.size - 1) / 10);
    assert(zgm_verify_integrity(pool));

    assert(zgm_free(pool, gap) && zgm_free(pool, after));
    assert(zgm_free(pool, image) && zgm_free(pool, linear));
    assert(measure(pool, block).largest_free == 121);
    assert(zgm_verify_integrity(pool));
}

static void select_expected(zgm_pool *pool, uint32_t mask, enum zgm_usage usage,
                            uint64_t bytes, uint32_t expected)
{
    uint32_t type;
    assert(zgm_select_type(pool, mask, usage, bytes, &type));
    assert(type == expected);
}

static void type_selection(bool unified)
{
    static const zgm_memory_type types[] = {
        {0, ZGM_DEVICE_LOCAL},
        {1, ZGM_DEVICE_LOCAL | ZGM_HOST_VISIBLE},
        {2, ZGM_HOST_VISIBLE | ZGM_HOST_CACHED},
    };
    fixture f;
    f.heaps[0] = f.heaps[1] = f.heaps[2] = (zgm_heap){.budget = 256};
    zgm_pool *pool = &f.pool;
    assert(zgm_init(pool, f.nodes, 32, f.blocks, 3, f.heaps, 3, types, 3, 1, unified));
    select_expected(pool, 7, ZGM_GPU_ONLY, 64, unified ? 1u : 0u);
    select_expected(pool, 7, ZGM_UPLOAD, 64, 1);
    select_expected(pool, 7, ZGM_READBACK, 64, 2);
    select_expected(pool, 4, ZGM_UPLOAD, 64, 2);
    assert(!zgm_select_type(pool, 3, ZGM_READBACK, 64, &(uint32_t){0}));
    assert(!zgm_select_type(pool, 1, ZGM_UPLOAD, 64, &(uint32_t){0}));
    assert(zgm_add_block(pool, 1, 256));
    select_expected(pool, 7, ZGM_UPLOAD, 1, 2);
    select_expected(pool, 7, ZGM_GPU_ONLY, 1, 0);
    assert(zgm_verify_integrity(pool));
}

static void hard_budget(void)
{
    fixture f;
    zgm_pool *pool = setup(&f, 32, 3, 128, 1);
    uint32_t block = zgm_add_block(pool, 0, 96);
    assert(block);
    assert(!zgm_add_block(pool, 0, 33));
    assert(!zgm_set_budget(pool, 0, 95));
    select_expected(pool, 1, ZGM_GPU_ONLY, 32, 0);
    uint32_t second = zgm_add_block(pool, 0, 32);
    assert(second && !zgm_add_block(pool, 0, 1));
    assert(!zgm_select_type(pool, 1, ZGM_GPU_ONLY, 1, &(uint32_t){0}));

    zgm_handle handle;
    zgm_request req = request(96, 1);
    assert(zgm_allocate(pool, &req, &handle));
    assert(location(pool, handle).block == block);
    assert(zgm_remove_block(pool, second));
    assert(zgm_set_budget(pool, 0, 96));
    assert(!zgm_add_block(pool, 0, 1));
    assert(zgm_free(pool, handle) && zgm_remove_block(pool, block));
    assert(!f.heaps[0].committed && zgm_verify_integrity(pool));
    assert(zgm_set_budget(pool, 0, UINT64_MAX));
    block = zgm_add_block(pool, 0, UINT64_MAX);
    assert(block && !zgm_add_block(pool, 0, 1));
    handle = allocate(pool, block, request(UINT64_MAX, UINT64_MAX));
    assert(zgm_verify_integrity(pool) && zgm_free(pool, handle));
    assert(measure(pool, block).largest_free == UINT64_MAX && zgm_verify_integrity(pool));
}

static void deferred_frames(void)
{
    fixture f;
    zgm_pool *pool = setup(&f, 32, 1, 90, 1);
    uint32_t block = zgm_add_block(pool, 0, 90);
    assert(block && zgm_advance_frame(pool, 0));
    zgm_handle late = allocate(pool, block, request(30, 1));
    zgm_handle early = allocate(pool, block, request(30, 1));
    zgm_handle middle = allocate(pool, block, request(30, 1));
    assert(zgm_free_deferred(pool, late, 9));
    assert(zgm_free_deferred(pool, early, 3));
    assert(zgm_free_deferred(pool, middle, 6));
    assert(!zgm_free(pool, early) && !zgm_free_deferred(pool, early, 4));

    zgm_stats stats = measure(pool, block);
    assert(stats.outstanding == 3 && stats.deferred == 3 && !stats.free_bytes);
    assert(zgm_verify_integrity(pool));
    assert(zgm_advance_frame(pool, 2));
    assert(location(pool, early).size == 30);
    assert(zgm_advance_frame(pool, 3) && zgm_advance_frame(pool, 3));
    assert(!zgm_advance_frame(pool, 2));
    assert(!zgm_locate(pool, early, &(zgm_location){0}));
    assert(location(pool, middle).offset == 60);
    assert(location(pool, late).offset == 0);
    assert(measure(pool, block).free_bytes == 30);
    assert(zgm_verify_integrity(pool));

    assert(zgm_advance_frame(pool, 8));
    stats = measure(pool, block);
    assert(stats.outstanding == 1 && stats.deferred == 1 && stats.largest_free == 60);
    assert(zgm_advance_frame(pool, 9));
    stats = measure(pool, block);
    assert(!stats.outstanding && !stats.deferred && stats.largest_free == 90);
    assert(zgm_verify_integrity(pool));
}

static void check_reservation(zgm_pool *pool, zgm_handle source, zgm_move_cmd cmd)
{
    assert(cmd.alloc_id.slot == source.slot && cmd.alloc_id.serial == source.serial);
    assert(cmd.ticket && cmd.size == 64);
    assert(location(pool, source).block == cmd.src_block);
    assert(location(pool, source).offset == cmd.src_offset);
    assert(!zgm_free(pool, source) && !zgm_free_deferred(pool, source, 5));
    zgm_request req = request(1, 1);
    assert(!zgm_allocate(pool, &req, &(zgm_handle){0}));
    zgm_stats stats = measure(pool, 0);
    assert(stats.outstanding == 1 && stats.moves == 1 && stats.reserved_bytes == 64);
    assert(!stats.free_bytes && zgm_verify_integrity(pool));
}

static void move_plans(void)
{
    fixture f;
    zgm_pool *pool = setup(&f, 32, 2, 128, 1);
    uint32_t dest = zgm_add_block(pool, 0, 64);
    uint32_t src = zgm_add_block(pool, 0, 64);
    assert(dest && src);
    zgm_request req = request(64, 1);
    req.movable = true;
    zgm_handle source = allocate(pool, src, req);
    zgm_move_cmd cmd;
    assert(!zgm_plan_moves(pool, 63, 32, &cmd, 1));
    assert(!zgm_plan_moves(pool, 64, 0, &cmd, 1));
    assert(!zgm_plan_moves(pool, 64, 32, &cmd, 0));
    assert(zgm_plan_moves(pool, 64, 32, &cmd, 1) == 1);
    assert(cmd.src_block == src && cmd.dst_block == dest && !cmd.dst_offset);
    check_reservation(pool, source, cmd);

    zgm_move_cmd wrong = cmd;
    wrong.dst_offset++;
    assert(!zgm_finish_move(pool, &wrong, true));
    wrong = cmd;
    wrong.alloc_id.serial++;
    assert(!zgm_finish_move(pool, &wrong, false));
    check_reservation(pool, source, cmd);

    assert(zgm_finish_move(pool, &cmd, false));
    assert(!zgm_finish_move(pool, &cmd, true));
    assert(location(pool, source).block == src);
    assert(measure(pool, dest).largest_free == 64);
    assert(zgm_verify_integrity(pool));

    zgm_move_cmd retry;
    assert(zgm_plan_moves(pool, 64, 32, &retry, 1) == 1);
    assert(retry.ticket != cmd.ticket && !zgm_finish_move(pool, &cmd, true));
    assert(zgm_finish_move(pool, &retry, true));
    assert(location(pool, source).block == dest && !location(pool, source).offset);
    assert(zgm_remove_block(pool, src));
    assert(zgm_free(pool, source) && zgm_verify_integrity(pool));
}

static void same_block_moves(void)
{
    fixture f;
    zgm_pool *pool = setup(&f, 32, 1, 128, 1);
    uint32_t block = zgm_add_block(pool, 0, 128);
    assert(block);
    zgm_request req = request(32, 1);
    zgm_handle hole = allocate(pool, block, req);
    req.movable = true;
    zgm_handle movable = allocate(pool, block, req);
    req.movable = false;
    zgm_handle fixed = allocate(pool, block, req);
    assert(zgm_free(pool, hole));
    zgm_move_cmd cmd;
    size_t planned = 0;
    for (unsigned scanned = 0; scanned < 32 && !planned; ++scanned)
        planned = zgm_plan_moves(pool, 32, 1, &cmd, 1);
    assert(planned == 1 && cmd.src_block == block && cmd.dst_block == block);
    assert(cmd.src_offset == 32 && cmd.dst_offset == 0);
    assert(zgm_finish_move(pool, &cmd, true));
    assert(location(pool, fixed).offset == 64 && location(pool, movable).offset == 0);
    assert(zgm_verify_integrity(pool));
}

static void move_batch_budget(void)
{
    fixture f;
    zgm_pool *pool = setup(&f, 32, 2, 128, 1);
    uint32_t dest = zgm_add_block(pool, 0, 64);
    uint32_t src = zgm_add_block(pool, 0, 64);
    assert(dest && src);
    zgm_request req = request(32, 1);
    req.movable = true;
    zgm_handle a = allocate(pool, src, req);
    zgm_handle b = allocate(pool, src, req);
    zgm_move_cmd moves[2];
    assert(zgm_plan_moves(pool, 63, 32, moves, 2) == 1);
    assert(zgm_plan_moves(pool, 32, 32, moves + 1, 1) == 1);
    assert(moves[0].dst_block == dest && moves[1].dst_block == dest);
    assert(moves[0].dst_offset != moves[1].dst_offset);
    assert(measure(pool, 0).reserved_bytes == 64 && zgm_verify_integrity(pool));

    assert(zgm_finish_move(pool, &moves[1], true));
    assert(zgm_finish_move(pool, &moves[0], true));
    assert(location(pool, a).block == dest && location(pool, b).block == dest);
    assert(zgm_remove_block(pool, src));
    assert(zgm_free(pool, a) && zgm_free(pool, b) && zgm_verify_integrity(pool));
}

static void metadata_exhaustion(void)
{
    fixture f;
    zgm_pool *pool = setup(&f, 3, 2, 128, 1);
    uint32_t block = zgm_add_block(pool, 0, 64);
    assert(block);
    zgm_handle first = allocate(pool, block, request(7, 1));
    zgm_request aligned = request(8, 9);
    assert(!zgm_allocate_in_block(pool, block, &aligned, &(zgm_handle){0}));
    zgm_stats stats = measure(pool, block);
    assert(stats.free_bytes == 57 && stats.largest_free == 57 && stats.outstanding == 1);
    assert(zgm_verify_integrity(pool));

    zgm_handle second = allocate(pool, block, request(8, 8));
    assert(location(pool, second).offset == 56);
    assert(!zgm_add_block(pool, 0, 64));
    assert(f.heaps[0].committed == 64 && measure(pool, 0).outstanding == 2);
    assert(zgm_verify_integrity(pool));
    zgm_handle exact = allocate(pool, block, request(49, 1));
    assert(zgm_free(pool, exact) && zgm_free(pool, second) && zgm_free(pool, first));
    assert(zgm_add_block(pool, 0, 64) && zgm_verify_integrity(pool));
}

static void audit_corruption(void)
{
    fixture f;
    zgm_pool *pool = setup(&f, 32, 1, 64, 1);
    uint32_t block = zgm_add_block(pool, 0, 64);
    assert(block);
    zgm_handle handle = allocate(pool, block, request(16, 1));
    assert(zgm_verify_integrity(pool));
    zgm_handle forged = {pool->spare, handle.serial};
    f.nodes[forged.slot - 1].serial = forged.serial;
    assert(!zgm_verify_integrity(pool) && !zgm_locate(pool, forged, &(zgm_location){0}));
    f.nodes[forged.slot - 1].serial = 0;
    f.blocks[block - 1].rows ^= 1;
    assert(!zgm_verify_integrity(pool));
    f.blocks[block - 1].rows ^= 1;
    ++f.heaps[0].committed;
    assert(!zgm_verify_integrity(pool));
    --f.heaps[0].committed;
    assert(zgm_verify_integrity(pool));
    assert(zgm_free(pool, handle));
}

int main(void)
{
    split_and_coalesce();
    granularity();
    type_selection(false);
    type_selection(true);
    hard_budget();
    deferred_frames();
    move_plans();
    same_block_moves();
    move_batch_budget();
    metadata_exhaustion();
    audit_corruption();
    return 0;
}
