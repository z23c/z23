/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zdrawstream/zdrawstream.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

enum { MANY = 10000 };
static zds_draw_item items[MANY], scratch[MANY], expected[MANY];

static zds_key make_key(uint32_t pass, uint32_t layer, uint32_t blend,
                        uint32_t pso, uint32_t material, uint32_t depth)
{
    zds_key key = 0;
    assert(zds_pack_key((zds_key_fields){pass, layer, blend, pso, material, depth}, &key));
    return key;
}

static void test_key_limits(void)
{
    assert(make_key(15, 3, 3, 16383, 16383, ZDS_DEPTH_MAX) == UINT64_MAX);
    const zds_key key = make_key(7, 1, 2, 17, 153, 333);
    assert(key == ((UINT64_C(7) << 60) | (UINT64_C(1) << 58) | (UINT64_C(2) << 56) |
                   (UINT64_C(17) << 42) | (UINT64_C(153) << 28) | 333));
    const zds_key_fields fields = zds_decode_key(key);
    assert(fields.render_pass == 7 && fields.layer == 1 && fields.blend_mode == 2);
    assert(fields.pso_id == 17 && fields.material_id == 153 && fields.depth_key == 333);
    const zds_key_fields bad[] = {
        {.render_pass = 16}, {.layer = 4}, {.blend_mode = 4}, {.pso_id = 16384},
        {.material_id = 16384}, {.depth_key = ZDS_DEPTH_MAX + 1},
    };
    zds_key untouched = key;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        assert(!zds_pack_key(bad[i], &untouched));
        assert(untouched == key);
    }
    assert(!zds_pack_key(fields, NULL));
}

static void test_depth(void)
{
    uint32_t normal = 0;
    uint32_t reversed = 0;
    uint32_t previous = 0;
    for (unsigned i = 0; i <= 4096; ++i) {
        const float depth = (float)i / 4096.0f;
        assert(zds_encode_depth(depth, false, &normal));
        assert(zds_encode_depth(1.0f - depth, true, &reversed));
        assert(normal == reversed && (i ? normal > previous : normal == 0));
        previous = normal;
    }
    assert(normal == ZDS_DEPTH_MAX);
    assert(zds_encode_depth(-0.0f, false, &normal) && normal == 0);
    assert(zds_encode_depth(-0.0f, true, &reversed) && reversed == ZDS_DEPTH_MAX);
    const float bad[] = {NAN, INFINITY, -INFINITY, -0.01f, 1.01f};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        assert(!zds_encode_depth(bad[i], false, &normal));
        assert(!zds_encode_depth(bad[i], true, &normal));
        assert(normal == 0);
    }
    assert(!zds_encode_depth(0.5f, false, NULL));
}

static void test_ordering(void)
{
    const zds_key ordered[] = {
        make_key(0, 0, 0, 1, 2, 2),
        make_key(0, 0, 0, 1, 2, 120),
        make_key(0, 0, 0, 1, 3, 0),
        make_key(0, 0, 0, 2, 0, 0),
        make_key(0, 0, 3, 99, 99, ZDS_DEPTH_MAX),
        make_key(0, 0, 1, 0, 0, 100),
        make_key(0, 0, 2, 0, 0, 100),
        make_key(0, 0, 1, 1, 0, 100),
        make_key(0, 0, 1, 0, 0, 0),
        make_key(0, 1, 0, 0, 0, 0),
        make_key(1, 0, 0, 0, 0, 0),
    };
    const size_t count = sizeof(ordered) / sizeof(ordered[0]);
    for (size_t i = 0; i < count; ++i)
        items[i].key = ordered[count - 1 - i];
    assert(zds_sort(items, count, scratch, count));
    for (size_t i = 0; i < count; ++i)
        assert(items[i].key == ordered[i]);

    assert(zds_sort_rank(make_key(15, 3, 3, 16383, 16383, 0)) == UINT64_MAX);
    assert(zds_sort_rank(make_key(0, 0, 1, 0, 0, ZDS_DEPTH_MAX)) == (UINT64_C(1) << 56));
}

static int order_u32(uint32_t a, uint32_t b)
{
    return (a > b) - (a < b);
}

static int compare_reference(const void *left, const void *right)
{
    const zds_draw_item *a = left;
    const zds_draw_item *b = right;
    const zds_key_fields fa = zds_decode_key(a->key), fb = zds_decode_key(b->key);
    if (fa.render_pass != fb.render_pass)
        return order_u32(fa.render_pass, fb.render_pass);
    if (fa.layer != fb.layer)
        return order_u32(fa.layer, fb.layer);
    if (!fa.blend_mode != !fb.blend_mode)
        return order_u32(fa.blend_mode, fb.blend_mode);
    if (fa.blend_mode && fa.depth_key != fb.depth_key)
        return order_u32(fb.depth_key, fa.depth_key);
    if (fa.pso_id != fb.pso_id)
        return order_u32(fa.pso_id, fb.pso_id);
    if (fa.material_id != fb.material_id)
        return order_u32(fa.material_id, fb.material_id);
    if (fa.blend_mode != fb.blend_mode)
        return order_u32(fa.blend_mode, fb.blend_mode);
    if (fa.depth_key != fb.depth_key)
        return order_u32(fa.depth_key, fb.depth_key);
    return order_u32(a->instance_id, b->instance_id);
}

static uint32_t next_random(uint32_t *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

static void test_radix(void)
{
    assert(zds_sort(NULL, 0, NULL, 0));
    items[0] = (zds_draw_item){.key = UINT64_MAX, .instance_id = 99};
    assert(zds_sort(items, 1, NULL, 0) && items[0].instance_id == 99);
    assert(!zds_sort(NULL, 1, NULL, 0));
    assert(!zds_sort(items, 2, NULL, 2));
    assert(!zds_sort(items, 2, scratch, 1));
    assert(!zds_sort(items, 2, items, 2));
    assert(!zds_sort(items, SIZE_MAX, scratch, SIZE_MAX));

    uint32_t rng = UINT32_C(0xff2d91d8);
    for (uint32_t i = 0; i < MANY; ++i) {
        const uint64_t high = next_random(&rng);
        const uint64_t low = next_random(&rng);
        items[i] = (zds_draw_item){.key = (high << 32) | low, .instance_id = i};
        if (i % 11 == 0)
            items[i].key = 42;
        expected[i] = items[i];
    }
    qsort(expected, MANY, sizeof(*expected), compare_reference);
    assert(zds_sort(items, MANY, scratch, MANY));
    for (size_t i = 0; i < MANY; ++i)
        assert(items[i].key == expected[i].key && items[i].instance_id == expected[i].instance_id);
}

static void test_skipped_bytes(void)
{
    const zds_draw_item sample[] = {
        {.key = 39, .instance_id = 1}, {.key = 8, .instance_id = 2},
        {.key = 8, .instance_id = 3}, {.key = 1, .instance_id = 4},
    };
    for (size_t i = 0; i < 4; ++i)
        items[i] = sample[i];
    assert(zds_sort(items, 4, scratch, 4));
    assert(items[0].instance_id == 4 && items[1].instance_id == 2);
    assert(items[2].instance_id == 3 && items[3].instance_id == 1);
    for (size_t i = 0; i < 4; ++i)
        items[i].key = 0;
    scratch[0].key = UINT64_MAX;
    assert(zds_sort(items, 4, scratch, 4));
    assert(scratch[0].key == UINT64_MAX && items[0].instance_id == 4);
}

static void assert_instances(const zds_draw_indexed_indirect *commands, size_t count,
                             const uint32_t *ids, const zds_draw_item *sorted, size_t total)
{
    size_t visited = 0;
    for (size_t i = 0; i < count; ++i) {
        const zds_draw_indexed_indirect cmd = commands[i];
        assert(cmd.first_instance == visited);
        for (uint32_t j = 0; j < cmd.instance_count; ++j) {
            assert(visited < total);
            assert(ids[visited] == sorted[visited].instance_id);
            assert(cmd.index_count == sorted[visited].index_count);
            assert(cmd.first_index == sorted[visited].first_index);
            assert(cmd.vertex_offset == sorted[visited].vertex_offset);
            ++visited;
        }
    }
    assert(visited == total);
}

static void assert_compile_result(zds_result result, const zds_batch *batches)
{
    assert(result.draw_calls_before == 9 && result.indirect_draws_after == 7);
    assert(result.merged_instances == 2 && result.instance_count == 9);
    assert(result.pso_switches_before == 4 && result.pso_switches_after == 1);
    assert(result.batch_count == 4);
    assert(batches[0].first_draw == 0 && batches[0].draw_count == 3);
    assert(batches[1].first_draw == 3 && batches[1].draw_count == 2);
    assert(batches[1].geometry_id == 4);
    assert(batches[2].first_draw == 5 && batches[2].pso_id == 2);
    assert(batches[3].first_draw == 6 && batches[3].draw_count == 1);
    assert(batches[3].render_pass == 1 && batches[3].layer == 2 && batches[3].blend_mode == 2);
}

static void test_compile(void)
{
    const zds_key a = make_key(0, 0, 0, 1, 8, 3);
    const zds_key b = make_key(0, 0, 0, 1, 8, 4);
    const zds_key c = make_key(0, 0, 0, 2, 8, 0);
    const zds_key far = make_key(1, 2, 2, 2, 8, 900);
    const zds_key near = make_key(1, 2, 2, 2, 8, 100);
    const zds_draw_item worker0[] = {
        {c, 3, 5, 12, 8, -4, 0}, {a, 3, 5, 12, 8, -4, 1},
        {near, 3, 5, 12, 8, -4, 2}, {b, 4, 6, 12, 8, -4, 3},
    };
    const zds_draw_item worker1[] = {
        {a, 3, 5, 12, 8, -4, 4}, {a, 3, 5, 12, 20, -4, 5},
        {a, 3, 6, 12, 20, -4, 6}, {a, 4, 6, 12, 20, -4, 7},
        {far, 3, 5, 12, 8, -4, 8},
    };
    const zds_stream streams[] = {{worker0, 4}, {NULL, 0}, {worker1, 5}};
    zds_draw_indexed_indirect commands[7];
    zds_batch batches[4];
    uint32_t ids[9];
    zds_output output = {commands, 7, ids, 9, batches, 4};
    zds_result result;
    size_t count;
    assert(zds_merge_streams(streams, 3, items, 9, &count) && count == 9);
    for (size_t i = 0; i < count; ++i)
        assert(items[i].instance_id == i);

    for (unsigned repeat = 0; repeat < 2; ++repeat) {
        assert(zds_compile(streams, 3, items, 9, scratch, 9, &output, &result));
        assert_compile_result(result, batches);
        assert(ids[0] == 1 && ids[1] == 4 && ids[7] == 8 && ids[8] == 2);
        assert(commands[0].instance_count == 2 && commands[6].instance_count == 2);
        assert_instances(commands, 7, ids, items, 9);
    }
}

static void test_merge_errors(void)
{
    const zds_stream bad[] = {{scratch, 1}, {NULL, 1}};
    size_t count = 111;
    items[0].key = 55;
    assert(!zds_merge_streams(bad, 2, items, 2, &count));
    assert(!zds_merge_streams(bad, 1, items, 0, &count));
    assert(!zds_merge_streams(bad, 1, NULL, 1, &count));
    assert(!zds_merge_streams(NULL, 1, items, 1, &count));
    assert(!zds_merge_streams(NULL, 0, NULL, 0, NULL));
    const zds_stream huge = {scratch, SIZE_MAX};
    assert(!zds_merge_streams(&huge, 1, items, SIZE_MAX, &count));
    assert(count == 111 && items[0].key == 55);
    assert(zds_merge_streams(NULL, 0, NULL, 0, &count) && count == 0);
}

static void test_compact_errors(void)
{
    zds_draw_indexed_indirect commands[2] = {{.first_instance = 77}};
    zds_batch batches[2] = {{.first_draw = 77}};
    uint32_t ids[2] = {77};
    zds_output output = {commands, 2, ids, 2, batches, 2};
    zds_result result = {.instance_count = 77};
    const zds_draw_item sample[2] = {{.key = UINT64_C(1) << 42}, {.key = 1}};
    assert(!zds_compact(sample, 2, &output, &result));
    assert(!zds_compact(NULL, 2, &output, &result));
    assert(!zds_compact(sample, 2, NULL, &result));
    assert(!zds_compact(sample, 2, &output, NULL));
    assert(!zds_compact(sample, SIZE_MAX, &output, &result));
    const zds_stream stream = {sample, 2};
    output.draw_capacity = 1;
    assert(!zds_compile(&stream, 1, items, 2, scratch, 2, &output, &result));
    output.draw_capacity = 2;
    output.batch_capacity = 1;
    assert(!zds_compact(items, 2, &output, &result));
    output.batch_capacity = 2;
    output.instance_capacity = 1;
    assert(!zds_compact(items, 2, &output, &result));
    output.instance_capacity = 2;
    output.instance_ids = NULL;
    assert(!zds_compact(items, 2, &output, &result));
    assert(result.instance_count == 77 && ids[0] == 77);
    assert(commands[0].first_instance == 77 && batches[0].first_draw == 77);
    assert(zds_compile(NULL, 0, NULL, 0, NULL, 0, &(zds_output){0}, &result));
    assert(!result.instance_count && !result.batch_count && !result.indirect_draws_after);
}

int main(void)
{
    static_assert(sizeof(zds_draw_indexed_indirect) == 20);
    test_key_limits();
    test_depth();
    test_ordering();
    test_radix();
    test_skipped_bytes();
    test_compile();
    test_merge_errors();
    test_compact_errors();
    puts("zdrawstream tests passed");
    return 0;
}
