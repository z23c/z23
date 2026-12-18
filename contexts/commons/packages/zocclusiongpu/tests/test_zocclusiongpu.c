/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"
#include <inttypes.h>
#include <math.h>

static bool build_validation(void)
{
    float depth[] = {0.25f, 0.5f, 0.75f, 0.5f, 0.75f, NAN};
    float scratch[] = {-1};
    zog_hiz hiz = {.levels = 19};
    size_t need = 9;
    SCENE_CHECK(zog_hiz_storage(0, 2, &need) == ZCONTRACT_INVALID_ARG && need == 9);
    SCENE_CHECK(zog_hiz_storage(3, 2, NULL) == ZCONTRACT_INVALID_ARG);
    SCENE_CHECK(zog_hiz_storage(3, 2, &need) == ZCONTRACT_OK && need == 1);
    SCENE_CHECK(zog_build_hiz(NULL, depth, 3, 2, false, scratch, 1) == ZCONTRACT_INVALID_ARG);
    SCENE_CHECK(zog_build_hiz(&hiz, NULL, 3, 2, false, scratch, 1) == ZCONTRACT_INVALID_ARG);
    SCENE_CHECK(zog_build_hiz(&hiz, depth, 0, 2, false, scratch, 1) == ZCONTRACT_INVALID_ARG);
    SCENE_CHECK(zog_build_hiz(&hiz, depth, 3, 2, false, NULL, 1) == ZCONTRACT_INVALID_ARG);
    SCENE_CHECK(zog_build_hiz(&hiz, depth, 3, 2, false, scratch, 0) == ZCONTRACT_CAPACITY);
    SCENE_CHECK(zog_build_hiz(&hiz, depth, 3, 2, false, depth + 1, 1) == ZCONTRACT_INVALID_ARG);
    SCENE_CHECK(zog_build_hiz(&hiz, depth, 3, 2, false, scratch, 1) == ZCONTRACT_OUT_OF_RANGE);
    depth[5] = INFINITY;
    SCENE_CHECK(zog_build_hiz(&hiz, depth, 3, 2, true, scratch, 1) == ZCONTRACT_OUT_OF_RANGE);
    SCENE_CHECK(hiz.levels == 19 && scratch[0] == -1);
    depth[5] = 1;
    SCENE_CHECK(zog_build_hiz(&hiz, depth, 3, 2, false, scratch, 1) == ZCONTRACT_OK);
    SCENE_CHECK(hiz.levels == 2 && scratch[0] == 1);
    depth[5] = 0;
    SCENE_CHECK(zog_build_hiz(&hiz, depth, 3, 2, true, scratch, 1) == ZCONTRACT_OK);
    SCENE_CHECK(scratch[0] == 0);
    SCENE_CHECK(zog_build_hiz(&hiz, depth, 1, 1, false, NULL, 0) == ZCONTRACT_OK);
    SCENE_CHECK(hiz.levels == 1 && hiz.data[0] == depth);
    return true;
}

static bool odd_overlap(void)
{
    float depth[25] = {0}, scratch[5];
    zog_hiz hiz;
    /* The central pixel overlaps all four 2x2 level-1 texels. */
    depth[12] = 1;
    SCENE_CHECK(zog_build_hiz(&hiz, depth, 5, 5, false, scratch, 5) == ZCONTRACT_OK);
    SCENE_CHECK(hiz.levels == 3 && hiz.width[1] == 2 && hiz.height[1] == 2);
    for (unsigned i = 0; i < 5; ++i)
        SCENE_CHECK(scratch[i] == 1);
    for (unsigned i = 0; i < 25; ++i)
        depth[i] = 1 - depth[i];
    SCENE_CHECK(zog_build_hiz(&hiz, depth, 5, 5, true, scratch, 5) == ZCONTRACT_OK);
    for (unsigned i = 0; i < 5; ++i)
        SCENE_CHECK(scratch[i] == 0);
    return true;
}

static bool query_validation(void)
{
    float depth = 0.5f;
    zog_hiz hiz;
    SCENE_CHECK(zog_build_hiz(&hiz, &depth, 1, 1, false, NULL, 0) == ZCONTRACT_OK);
    zog_view view = {.hiz = &hiz};
    memcpy(view.view_proj, identity, sizeof identity);
    struct zcol_aabb box = {{-0.1f, -0.1f, 0}, {0.1f, 0.1f, 0.25f}};
    zog_visibility visible = ZOG_HIZ_CULLED;
    SCENE_CHECK(zog_test_aabb(NULL, &box, &visible) == ZCONTRACT_INVALID_ARG);
    SCENE_CHECK(zog_test_aabb(&view, NULL, &visible) == ZCONTRACT_INVALID_ARG);
    SCENE_CHECK(zog_test_aabb(&view, &box, NULL) == ZCONTRACT_INVALID_ARG);
    view.view_proj[0] = NAN;
    SCENE_CHECK(zog_test_aabb(&view, &box, &visible) == ZCONTRACT_OUT_OF_RANGE);
    view.view_proj[0] = INFINITY;
    SCENE_CHECK(zog_test_aabb(&view, &box, &visible) == ZCONTRACT_OUT_OF_RANGE);
    view.view_proj[0] = 1;
    box.max.x = NAN;
    SCENE_CHECK(zog_test_aabb(&view, &box, &visible) == ZCONTRACT_OUT_OF_RANGE);
    box.max.x = INFINITY;
    SCENE_CHECK(zog_test_aabb(&view, &box, &visible) == ZCONTRACT_OUT_OF_RANGE);
    box.max.x = 0.1f;
    SCENE_CHECK(visible == ZOG_HIZ_CULLED);
    SCENE_CHECK(zog_test_aabb(&view, &box, &visible) == ZCONTRACT_OK);
    SCENE_CHECK(visible == ZOG_VISIBLE); /* A depth tie stays visible. */
    view = perspective(&hiz, 0);
    box.min.z = -0.1f;
    box.max.z = 2;
    SCENE_CHECK(zog_test_aabb(&view, &box, &visible) == ZCONTRACT_OK && visible == ZOG_VISIBLE);
    box.min.z = 0.75f;
    SCENE_CHECK(zog_test_aabb(&view, &box, &visible) == ZCONTRACT_OK && visible == ZOG_VISIBLE);
    SCENE_CHECK(zog_build_hiz(&hiz, &depth, 1, 1, true, NULL, 0) == ZCONTRACT_OK);
    visible = ZOG_HIZ_CULLED;
    SCENE_CHECK(zog_test_aabb(&view, &box, &visible) == ZCONTRACT_OK && visible == ZOG_VISIBLE);
    /* Crossing near bypasses even an otherwise conclusive right-plane rejection. */
    box.min.x = 3;
    box.max.x = 4;
    SCENE_CHECK(zog_test_aabb(&view, &box, &visible) == ZCONTRACT_OK && visible == ZOG_VISIBLE);
    box.min.z = 1.25f;
    SCENE_CHECK(zog_test_aabb(&view, &box, &visible) == ZCONTRACT_OK && visible == ZOG_FRUSTUM_CULLED);
    return true;
}

static bool rounded_depth_ties(void)
{
    float depth = 0.5f;
    zog_hiz hiz;
    zog_view view = {.hiz = &hiz};
    memcpy(view.view_proj, identity, sizeof identity);
    struct zcol_aabb box = {{-0.1f, -0.1f, 0x1p-25f}, {0.1f, 0.1f, 0.25f}};
    for (unsigned reverse = 0; reverse < 2; ++reverse) {
        SCENE_CHECK(zog_build_hiz(&hiz, &depth, 1, 1, reverse, NULL, 0) == ZCONTRACT_OK);
        zog_visibility visible;
        SCENE_CHECK(zog_test_aabb(&view, &box, &visible) == ZCONTRACT_OK);
        SCENE_CHECK(visible == ZOG_VISIBLE);
    }
    return true;
}

static bool pack_validation(void)
{
    float depth = 1;
    zog_hiz hiz;
    SCENE_CHECK(zog_build_hiz(&hiz, &depth, 1, 1, false, NULL, 0) == ZCONTRACT_OK);
    zog_view view = {.hiz = &hiz};
    memcpy(view.view_proj, identity, sizeof identity);
    zog_candidate items[] = {
        {{{-0.1f, -0.1f, 0.25f}, {0.1f, 0.1f, 0.5f}}, {3, 1, 0, 0, 7}},
        {{{-0.1f, -0.1f, 0.25f}, {0.1f, 0.1f, 0.5f}}, {8, 1, 0, 0, 8}},
    };
    zrender_indirect_cmd records[2] = {{.index_count = 99}, {.index_count = 100}};
    uint8_t packets[ZCMDBUF_PACKET_SIZE];
    uint8_t before[sizeof packets];
    memset(packets, 0xa5, sizeof packets);
    memcpy(before, packets, sizeof before);
    zog_stats stats = {.tested = 99};
    zog_output output = {records, 1, packets, sizeof packets};
    SCENE_CHECK(zog_cull_and_pack(&view, &view, items, 2, &output, &stats) == ZCONTRACT_CAPACITY);
    output.record_capacity = 2;
    output.packet_capacity = sizeof packets - 1;
    SCENE_CHECK(zog_cull_and_pack(&view, &view, items, 2, &output, &stats) == ZCONTRACT_CAPACITY);
    output.packet_capacity = sizeof packets;
    SCENE_CHECK(zog_cull_and_pack(&view, &view, NULL, 2, &output, &stats) == ZCONTRACT_INVALID_ARG);
    output.records = &items[0].draw;
    SCENE_CHECK(zog_cull_and_pack(&view, &view, items, 2, &output, &stats) == ZCONTRACT_INVALID_ARG);
    output.records = records;
    output.packets = (uint8_t *)(void *)records;
    SCENE_CHECK(zog_cull_and_pack(&view, &view, items, 2, &output, &stats) == ZCONTRACT_INVALID_ARG);
    output.packets = packets;
    items[1].bounds.min.z = NAN;
    SCENE_CHECK(zog_cull_and_pack(&view, &view, items, 2, &output, &stats) == ZCONTRACT_OUT_OF_RANGE);
    SCENE_CHECK(stats.tested == 99 && memcmp(packets, before, sizeof packets) == 0);
    SCENE_CHECK(records[0].index_count == 99 && records[1].index_count == 100);
    SCENE_CHECK(items[0].draw.index_count == 3);
    SCENE_CHECK(zog_cull_and_pack(&view, &view, NULL, 0, &(zog_output){0}, &stats) == ZCONTRACT_OK);
    SCENE_CHECK(stats.tested == 0 && stats.visible == 0 && stats.packet_count == 0);
    return true;
}

static bool depth_field(void)
{
    static float base[512*256], scratch[43691];
    zog_hiz h;
    const unsigned offsets[] = {0, 32768, 40960, 43008};
    for (unsigned i = 0; i < 512*256; ++i) base[i] = 0.75f;
    base[511 + 255*512] = 0;
    SCENE_CHECK(zog_build_hiz(&h, base, 512, 256, true, scratch, 43691) == ZCONTRACT_OK);
    SCENE_CHECK(h.levels == 10);
    for (unsigned i = 1; i < h.levels; ++i) {
        if (i <= 4) SCENE_CHECK(h.data[i] == scratch + offsets[i-1]);
        unsigned n = h.width[i] * h.height[i];
        for (unsigned j = 0; j < n; ++j)
            SCENE_CHECK(h.data[i][j] == (j+1 == n ? 0 : 0.75f));
    }
    return true;
}

int main(void)
{
    struct zcontract_digest digest;
    if (!depth_field() || !scenario(&digest) || !build_validation() || !odd_overlap() ||
        !query_validation() || !rounded_depth_ties() || !pack_validation())
        return 1;
    uint64_t result = zcontract_digest_finish(&digest);
    if (result != UINT64_C(0x0788f5ef2da36c25)) {
        fprintf(stderr, "golden digest mismatch: %016" PRIx64 "\n", result);
        return 1;
    }
    printf("%016" PRIx64 "\n", result);
    return 0;
}
