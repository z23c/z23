/* SPDX-License-Identifier: Apache-2.0 */
#include "workload.h"

static void test_failures(void)
{
    struct fixture f;
    memset(&f, 0x23, sizeof f);
    unsigned char before[sizeof f];
    memcpy(before, &f, sizeof f);
    assert(!zvkm_block_init(&f.block, f.nodes, 64, 32, 3));
    assert(!zvkm_block_init(&f.block, f.nodes, 0, 32, 1));
    assert(!zvkm_block_init(&f.block, (struct zvkm_node *)&f.block, 1, 32, 1));
    assert(memcmp(before, &f, sizeof f) == 0);

    assert(zvkm_block_init(&f.block, f.nodes, 1, 32, 1));
    struct zvkm_allocation out = {7, 8, 9};
    unsigned char old_out[sizeof out];
    memcpy(old_out, &out, sizeof out);
    memcpy(before, &f, sizeof f);
    assert(!zvkm_alloc(&f.block, 31, 1, ZVKM_LINEAR, &out));
    assert(!zvkm_alloc(&f.block, 0, 1, ZVKM_LINEAR, &out));
    assert(!zvkm_alloc(&f.block, 32, 3, ZVKM_LINEAR, &out));
    assert(!zvkm_alloc(&f.block, 32, 1, (enum zvkm_resource_kind)2, &out));
    assert(!zvkm_alloc(&f.block, 32, 1, ZVKM_LINEAR, (struct zvkm_allocation *)f.nodes));
    assert(!zvkm_block_stats(&f.block, (struct zvkm_stats *)f.nodes));
    assert(memcmp(old_out, &out, sizeof out) == 0);
    assert(memcmp(before, &f, sizeof f) == 0);
}

static void test_handles(void)
{
    struct fixture f;
    struct zvkm_allocation a, b;
    assert(zvkm_block_init(&f.block, f.nodes, 2, 32, 1));
    assert(zvkm_alloc(&f.block, 32, 1, ZVKM_LINEAR, &a));
    assert(zvkm_free(&f.block, a.handle));
    unsigned char before[sizeof f];
    memcpy(before, &f, sizeof f);
    assert(!zvkm_free(&f.block, a.handle));
    assert(memcmp(before, &f, sizeof f) == 0);
    assert(zvkm_alloc(&f.block, 32, 1, ZVKM_LINEAR, &b));
    assert(a.handle != b.handle);
    memcpy(before, &f, sizeof f);
    assert(!zvkm_free(&f.block, a.handle));
    assert(memcmp(before, &f, sizeof f) == 0);

    uint32_t slot = zcontract_handle_unpack(b.handle).index;
    f.nodes[slot].generation = ZCONTRACT_GENERATION_MAX;
    zcontract_handle last = zcontract_handle_pack(slot, ZCONTRACT_GENERATION_MAX,
                                                   zcontract_handle_unpack(b.handle).type_tag);
    assert(zvkm_free(&f.block, last));
    assert(zvkm_alloc(&f.block, 32, 1, ZVKM_LINEAR, &b));
    assert(zcontract_handle_unpack(b.handle).index != slot);
    assert(!zvkm_free(&f.block, last));
}

static void test_large_block(void)
{
    struct fixture f;
    struct zvkm_allocation a, b;
    struct zvkm_stats stats;
    uint64_t half = UINT64_C(1) << 63;
    assert(zvkm_block_init(&f.block, f.nodes, 64, UINT64_MAX, 65536));
    assert(zvkm_alloc(&f.block, half + 1, 1, ZVKM_LINEAR, &a));
    unsigned char before[sizeof f], before_b[sizeof b];
    memset(&b, 0x23, sizeof b);
    memcpy(before_b, &b, sizeof b);
    memcpy(before, &f, sizeof f);
    assert(!zvkm_alloc(&f.block, 1, half, ZVKM_OPTIMAL, &b));
    assert(memcmp(before, &f, sizeof f) == 0);
    assert(memcmp(before_b, &b, sizeof b) == 0);
    assert(zvkm_block_stats(&f.block, &stats));
    assert(stats.used_bytes == half + 1);
    assert(stats.largest_free_block == half - 2);
    assert(stats.used_bytes + stats.free_bytes == UINT64_MAX);
}

static void test_right_neighbor(void)
{
    struct fixture f;
    struct zvkm_allocation a, b, c;
    assert(zvkm_block_init(&f.block, f.nodes, 64, 16384, 4096));
    assert(zvkm_alloc(&f.block, 5000, 1, ZVKM_OPTIMAL, &a));
    assert(zvkm_alloc(&f.block, 1000, 1, ZVKM_OPTIMAL, &b));
    assert(b.offset == 5000);
    assert(zvkm_free(&f.block, a.handle));
    assert(zvkm_alloc(&f.block, 5000, 1, ZVKM_LINEAR, &c));
    assert(c.offset == 8192);
    assert(zvkm_alloc(&f.block, 4096, 1, ZVKM_LINEAR, &a));
    assert(a.offset == 0);
}

static void test_fit_choices(void)
{
    struct fixture f;
    struct zvkm_allocation a, b, c;
    assert(zvkm_block_init(&f.block, f.nodes, 64, 9, 1));
    assert(zvkm_alloc(&f.block, 4, 1, ZVKM_LINEAR, &a));
    assert(zvkm_alloc(&f.block, 1, 1, ZVKM_LINEAR, &b));
    assert(zvkm_alloc(&f.block, 4, 1, ZVKM_LINEAR, &c));
    assert(zvkm_free(&f.block, a.handle) && zvkm_free(&f.block, c.handle));
    assert(zvkm_alloc(&f.block, 4, 4, ZVKM_LINEAR, &a));
    assert(a.offset == 0);

    assert(zvkm_block_init(&f.block, f.nodes, 3, 16, 1));
    assert(zvkm_alloc(&f.block, 1, 1, ZVKM_LINEAR, &a));
    assert(zvkm_alloc(&f.block, 4, 4, ZVKM_LINEAR, &b));
    assert(b.offset == 12);
}

static void test_alias_minimum(void)
{
    struct zvkm_resource resources[] = {
        {1, 5, 1, ZVKM_LINEAR, 0, 1}, {2, 3, 8, ZVKM_LINEAR, 1, 2}
    };
    struct zvkm_alias_work work[2];
    struct zvkm_placement placements[2];
    struct zvkm_alias_plan plan;
    assert(zvkm_plan_aliasing(resources, 2, 1, work, 2, placements, 2, &plan));
    assert(plan.total_heap_bytes == 8);
    assert(placements[0].offset == 3 && placements[1].offset == 0);
    check_layout(resources, placements, 2, 1, plan.total_heap_bytes);

    resources[1].kind = ZVKM_OPTIMAL;
    assert(zvkm_plan_aliasing(resources, 2, 8, work, 2, placements, 2, &plan));
    assert(plan.total_heap_bytes == 11);
    check_layout(resources, placements, 2, 8, plan.total_heap_bytes);

    resources[0].size = UINT64_MAX;
    resources[1].first_pass = 2;
    assert(zvkm_plan_aliasing(resources, 2, 8, work, 2, placements, 2, &plan));
    assert(plan.total_heap_bytes == UINT64_MAX);
    check_layout(resources, placements, 2, 8, plan.total_heap_bytes);

    assert(zvkm_plan_aliasing(nullptr, 0, 1, nullptr, 0, nullptr, 0, &plan));
    assert(plan.total_heap_bytes == 0 && plan.aliasing_savings_ratio == 0);
}

static void test_alias_failures(void)
{
    struct zvkm_resource resources[] = {
        {1, 3, 1, ZVKM_LINEAR, 0, 1}, {2, 1, 1, ZVKM_OPTIMAL, 2, 1}
    };
    struct zvkm_alias_work work[2];
    struct zvkm_placement placements[2];
    struct zvkm_alias_plan plan;
    memset(work, 0xa1, sizeof work);
    memset(placements, 0xb2, sizeof placements);
    memset(&plan, 0xc3, sizeof plan);
    unsigned char old_work[sizeof work], old_placements[sizeof placements], old_plan[sizeof plan];
    memcpy(old_work, work, sizeof work);
    memcpy(old_placements, placements, sizeof placements);
    memcpy(old_plan, &plan, sizeof plan);
    assert(!zvkm_plan_aliasing(resources, 2, 1, work, 2, placements, 2, &plan));
    resources[1].last_pass = 2;
    assert(!zvkm_plan_aliasing(resources, 2, 3, work, 2, placements, 2, &plan));
    assert(!zvkm_plan_aliasing(resources, 2, 1, work, 1, placements, 2, &plan));
    assert(!zvkm_plan_aliasing(resources, 2, 1, work, 2, (struct zvkm_placement *)work, 2, &plan));

    resources[1].first_pass = 1;
    resources[0].size = (UINT64_C(1) << 63) + 1;
    resources[1].size = (UINT64_C(1) << 63) - 2;
    assert(!zvkm_plan_aliasing(resources, 2, UINT64_C(1) << 63, work, 2, placements, 2, &plan));
    resources[0].size = UINT64_MAX;
    assert(!zvkm_plan_aliasing(resources, 2, 1, work, 2, placements, 2, &plan));
    assert(memcmp(old_work, work, sizeof work) == 0);
    assert(memcmp(old_placements, placements, sizeof placements) == 0);
    assert(memcmp(old_plan, &plan, sizeof plan) == 0);
}

int main(void)
{
    test_failures();
    test_handles();
    test_large_block();
    test_right_neighbor();
    test_fit_choices();
    test_alias_minimum();
    test_alias_failures();
    uint64_t golden = zvkm_workload();
    assert(golden == UINT64_C(0x08e93e97cda21cc0));
    printf("%016" PRIx64 "\n", golden);
    return 0;
}
