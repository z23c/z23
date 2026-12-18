/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVKM_WORKLOAD_H
#define ZVKM_WORKLOAD_H
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <zvkmem/zvkmem.h>

struct fixture {
    struct zvkm_block block;
    struct zvkm_node nodes[64];
};

static void fold(struct zcontract_digest *digest, uint64_t value)
{
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; ++i) {
        bytes[i] = (unsigned char)(value & 0xffu);
        value >>= 8;
    }
    assert(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void check_layout(const struct zvkm_resource *resources,
                          const struct zvkm_placement *placements, size_t count,
                          uint64_t granularity, uint64_t total_heap_bytes)
{
    for (size_t i = 0; i < count; ++i) {
        uint64_t start = placements[i].offset;
        uint64_t end = start + resources[i].size;
        assert(placements[i].id == resources[i].id);
        assert(start % resources[i].alignment == 0 && end <= total_heap_bytes);
        for (size_t j = 0; j < i; ++j) {
            if (resources[i].first_pass > resources[j].last_pass ||
                resources[j].first_pass > resources[i].last_pass)
                continue;
            uint64_t other = placements[j].offset;
            uint64_t other_end = other + resources[j].size;
            assert(end <= other || other_end <= start);
            if (resources[i].kind != resources[j].kind)
                assert((end - 1) / granularity < other / granularity ||
                       (other_end - 1) / granularity < start / granularity);
        }
    }
}

static void memory_selection(struct zcontract_digest *digest)
{
    const struct zvkm_device_caps caps = {
        .type_count = 5, .heap_count = 2,
        .types = {
            {ZVKM_DEVICE_LOCAL, 0},
            {ZVKM_HOST_VISIBLE | ZVKM_HOST_COHERENT, 1},
            {ZVKM_HOST_VISIBLE | ZVKM_HOST_CACHED, 1},
            {ZVKM_DEVICE_LOCAL | ZVKM_LAZILY_ALLOCATED, 0},
            {ZVKM_DEVICE_LOCAL | ZVKM_HOST_VISIBLE | ZVKM_HOST_COHERENT, 0}
        },
        .heaps = {{12000, 2000}, {12000, 1000}}
    };
    const uint32_t expected[] = {0, 4, 1, 3};
    uint32_t index;
    for (unsigned intent = 0; intent < 4; ++intent) {
        assert(zvkm_select_memory_type(&caps, (enum zvkm_usage)intent, UINT32_MAX, 4096, &index));
        assert(index == expected[intent]);
        fold(digest, index);
    }
    assert(zvkm_select_memory_type(&caps, ZVKM_GPU_TO_CPU, 0x1du, 4096, &index));
    assert(index == 2);
    fold(digest, index);
    uint32_t before = index;
    assert(!zvkm_select_memory_type(&caps, ZVKM_GPU_ONLY, UINT32_MAX, 10001, &index));
    assert(!zvkm_select_memory_type(&caps, ZVKM_GPU_ONLY, 1u << 3, 1, &index));
    assert(!zvkm_select_memory_type(&caps, ZVKM_GPU_ONLY, UINT32_MAX, 0, &index));
    assert(!zvkm_select_memory_type(&caps, ZVKM_GPU_ONLY, UINT32_MAX, 1,
                                    (uint32_t *)&caps.heaps[0]));
    assert(memcmp(&before, &index, sizeof index) == 0);
}

static void small_frame_graph(struct zcontract_digest *digest, const struct zvkm_block *block)
{
    struct zvkm_resource resources[32];
    struct zvkm_alias_work work[32];
    struct zvkm_placement placements[32];
    struct zvkm_alias_plan plan;
    for (uint32_t i = 0; i < 16; ++i) {
        resources[2 * i] = (struct zvkm_resource){2 * i, 4096, 256, ZVKM_LINEAR, i, i};
        resources[2 * i + 1] = (struct zvkm_resource){2 * i + 1, 4096, 4096, ZVKM_OPTIMAL, i, i};
    }
    assert(zvkm_plan_aliasing(resources, 32, 4096, work, 32, placements, 32, &plan));
    assert(plan.total_heap_bytes == 8192 && plan.aliasing_savings_ratio >= 0.4);
    check_layout(resources, placements, 32, 4096, plan.total_heap_bytes);
    uint64_t block_digest;
    assert(zvkm_block_digest(block, &plan, placements, 32, &block_digest));
    fold(digest, block_digest);
}

static void check_defrag(struct fixture *f, struct zcontract_digest *digest)
{
    struct zvkm_move moves[4];
    size_t count = 42;
    memset(moves, 0x43, sizeof moves);
    unsigned char before[sizeof *f], old_moves[sizeof moves], old_count[sizeof count];
    memcpy(before, f, sizeof *f);
    memcpy(old_moves, moves, sizeof moves);
    memcpy(old_count, &count, sizeof count);
    assert(!zvkm_plan_defrag(&f->block, moves, 1, &count));
    assert(memcmp(old_moves, moves, sizeof moves) == 0);
    assert(memcmp(old_count, &count, sizeof count) == 0);
    assert(zvkm_plan_defrag(&f->block, moves, 4, &count));
    assert(count == 2);
    assert(moves[0].src_offset == 8192 && moves[0].dst_offset == 0);
    assert(moves[1].src_offset == 20480 && moves[1].dst_offset == 8192);
    for (size_t i = 0; i < count; ++i) {
        assert(moves[i].dst_offset + moves[i].size <= moves[i].src_offset);
        fold(digest, moves[i].src_offset);
        fold(digest, moves[i].dst_offset);
        fold(digest, moves[i].size);
        fold(digest, moves[i].handle);
    }
    assert(memcmp(before, f, sizeof *f) == 0);
}

static void check_mixed_ranges(const struct zvkm_allocation *allocations,
                               const enum zvkm_resource_kind *kinds, size_t i)
{
    assert(allocations[i].offset % 256 == 0);
    for (size_t j = 0; j < i; ++j) {
        uint64_t a = allocations[i].offset, b = allocations[j].offset;
        uint64_t end_a = a + allocations[i].size, end_b = b + allocations[j].size;
        assert(end_a <= b || end_b <= a);
        if (kinds[i] != kinds[j])
            assert((end_a - 1) / 4096 < b / 4096 || (end_b - 1) / 4096 < a / 4096);
    }
}

static void alloc_workload(struct fixture *f, struct zcontract_digest *digest)
{
    const uint64_t sizes[] = {5000, 5000, 4000, 9000};
    const enum zvkm_resource_kind kinds[] = {ZVKM_LINEAR, ZVKM_OPTIMAL, ZVKM_OPTIMAL, ZVKM_LINEAR};
    struct zvkm_allocation allocations[4];
    const uint32_t release_order[] = {0, 2, 3, 1};
    uint64_t block_digest;
    assert(zvkm_block_init(&f->block, f->nodes, 64, 65536, 4096));
    for (size_t i = 0; i < 4; ++i) {
        assert(zvkm_alloc(&f->block, sizes[i], 256, kinds[i], &allocations[i]));
        check_mixed_ranges(allocations, kinds, i);
    }
    assert(allocations[1].offset == 8192);
    assert(zvkm_block_digest(&f->block, nullptr, nullptr, 0, &block_digest));
    fold(digest, block_digest);
    for (size_t i = 0; i < 4; ++i) {
        assert(zvkm_free(&f->block, allocations[release_order[i]].handle));
        if (i == 1)
            check_defrag(f, digest);
        assert(zvkm_block_digest(&f->block, nullptr, nullptr, 0, &block_digest));
        fold(digest, block_digest);
    }
}

static void shuffled_workload(struct zcontract_digest *digest)
{
    struct fixture f;
    struct zvkm_allocation allocations[16];
    enum zvkm_resource_kind kinds[16];
    assert(zvkm_block_init(&f.block, f.nodes, 64, 131072, 4096));
    for (size_t i = 0; i < 16; ++i) {
        kinds[i] = i % 3 ? ZVKM_LINEAR : ZVKM_OPTIMAL;
        assert(zvkm_alloc(&f.block, 300 + 123 * i, 256, kinds[i], &allocations[i]));
        check_mixed_ranges(allocations, kinds, i);
    }
    uint32_t random = 42;
    for (size_t i = 16; i > 0; --i) {
        random = random * UINT32_C(1664525) + UINT32_C(1013904223);
        size_t slot = (random >> 16) % i;
        assert(zvkm_free(&f.block, allocations[slot].handle));
        allocations[slot] = allocations[i - 1];
    }
    struct zvkm_stats stats;
    assert(zvkm_block_stats(&f.block, &stats));
    assert(stats.largest_free_block == f.block.block_size);
    uint64_t block_digest;
    assert(zvkm_block_digest(&f.block, nullptr, nullptr, 0, &block_digest));
    fold(digest, block_digest);
}

static uint64_t zvkm_workload(void)
{
    struct fixture f;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    alloc_workload(&f, &digest);
    struct zvkm_stats stats;
    assert(zvkm_block_stats(&f.block, &stats));
    assert(stats.used_bytes == 0 && stats.free_bytes == f.block.block_size);
    assert(stats.largest_free_block == stats.free_bytes && stats.fragmentation_ratio == 0);
    assert(stats.live_allocations == 0);
    small_frame_graph(&digest, &f.block);
    memory_selection(&digest);
    shuffled_workload(&digest);
    return zcontract_digest_finish(&digest);
}

#endif
