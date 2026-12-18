/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scene.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void test_projection(void)
{
    const float perspective[] = {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1.25f, 1, 0, 0, -2.25f, 0};
    const zvisdraw_candidate input[] = {
        {.draw = {.min = {0, 0, 0.75f}, .max = {0.1f, 0.1f, 1.25f}}},
        {.draw = {.min = {0, 0, 2}, .max = {0.1f, 0.1f, 2.25f}}},
        {.draw = {.min = {0, 0, -2}, .max = {0.1f, 0.1f, -1}}},
    };
    zvisdraw_view view;
    zvisdraw_visibility mask[3];
    zrender_indirect_cmd draws[3];
    zvisdraw_batch batch = {0};
    zvisdraw_stats stats;
    zrender_hiz hiz;
    for (unsigned reverse = 0; reverse <= 1; ++reverse) {
        float depth = reverse ? 1.f : 0.f;
        assert(zvisdraw_view_init(&view, perspective, (struct zmsh_vec3){0}));
        assert(zvisdraw_classify(&view, NULL, input, 3, mask));
        assert(zrender_hiz_build(&hiz, &depth, 1, 1, reverse != 0, NULL, 0));
        assert(zvisdraw_compact(&view, &hiz, input, 3, mask, &batch, 1, draws, 3, &stats));
        assert(stats.frustum_culled == 1 && stats.occluded == 1 && stats.emitted == 1);
        assert(mask[0].visible && !mask[1].visible && mask[2].outside);
    }
}

static void test_spheres(void)
{
    const struct zmsh_meshlet far = {.bounds_center = {2, 0, 0}, .bounds_radius = 0.5f};
    const struct zmsh_meshlet huge = {
        .bounds_center = {0x1p127f, 0, 0}, .bounds_radius = 0x1p127f,
    };
    zvisdraw_candidate input = {
        .draw = {.min = {0, -1, -1}, .max = {3, 1, 1}}, .meshlet = &far,
    };
    zvisdraw_view view;
    zvisdraw_visibility mask;
    assert(zvisdraw_view_init(&view, identity_vp, (struct zmsh_vec3){0}));
    assert(zvisdraw_classify(&view, NULL, &input, 1, &mask) && mask.outside);
    float wide[16];
    memcpy(wide, identity_vp, sizeof(wide));
    wide[0] = 0x1p-127f;
    input.meshlet = &huge;
    assert(zvisdraw_view_init(&view, wide, (struct zmsh_vec3){0}));
    assert(zvisdraw_classify(&view, NULL, &input, 1, &mask) && !mask.outside);
}

static void test_lod(void)
{
    zvisdraw_view view;
    const struct zmsh_meshlet meshlet = {.bounds_radius = 0.25f};
    const struct zml_lod_level levels[] = {{0, 12, 0}, {12, 6, 0.1f}, {18, 3, 0.2f}};
    const zvm_cluster clusters[] = {
        {{0, 0, 0}, 0.25f, 0, 4, 0},
        {{0, 0, 0}, 0.25f, 0.1f, 2, 1},
    };
    const zvm_group_spec groups[] = {{1, 0, 0}, {1, 0, 1}};
    zvm_hierarchy mesh;
    zvm_cut cut;
    uint32_t level;
    assert(zvm_build_hierarchy(&mesh, clusters, 2, groups, 2));
    assert(zvisdraw_view_init(&view, identity_vp, (struct zmsh_vec3){0, 0, -1}));
    assert(zvisdraw_meshlet_lod(&level, &view, &meshlet, levels, 3, 100, 20) && level == 1);
    assert(zvisdraw_cluster_cut(&cut, &view, &mesh, 100, 20));
    assert(cut.count == 1 && cut.index[0] == 1);
    assert(zvisdraw_view_init(&view, identity_vp, (struct zmsh_vec3){0}));
    assert(zvisdraw_meshlet_lod(&level, &view, &meshlet, levels, 3, 100, 20) && level == 0);
    assert(zvisdraw_cluster_cut(&cut, &view, &mesh, 100, 20));
    assert(cut.count == 1 && cut.index[0] == 0);
}

static void test_capacity(void)
{
    const zvisdraw_candidate candidate = {.draw = {.cmd = {3, 1, 0, 0, 7}}, .batch = 1};
    zvisdraw_batch batches[] = {{.pipeline = 1}, {.pipeline = 2}};
    zvisdraw_view view;
    zvisdraw_visibility mask;
    zvisdraw_stats stats;
    zrender_indirect_cmd draw = {.first_instance = 99};
    assert(zvisdraw_view_init(&view, identity_vp, (struct zmsh_vec3){0}));
    assert(zvisdraw_classify(&view, NULL, &candidate, 1, &mask));
    assert(!zvisdraw_compact(&view, NULL, &candidate, 1, &mask, batches, 2, &draw, 0, &stats));
    assert(stats.emitted == 0 && draw.first_instance == 99);
    assert(zvisdraw_compact(&view, NULL, &candidate, 1, &mask, batches, 2, &draw, 1, &stats));
    assert(draw.first_instance == 7 && stats.draw_calls == 1);
    assert(batches[0].count == 0 && batches[1].first == 0 && batches[1].count == 1);
}

static void test_emit_failure(void)
{
    uint8_t bytes[ZCMDBUF_PACKET_SIZE * 8];
    zcmdbuf_encoder enc;
    zvisdraw_batch batches[] = {{.count = 1}, {.pipeline = 1, .first = 1, .count = 1}};
    assert(zcmdbuf_encoder_init(&enc, bytes, sizeof(bytes)) == ZCMDBUF_OK);
    assert(zcmdbuf_encoder_emit(&enc, ZCMDBUF_OP_BEGIN_PASS, (uint32_t[]){0}, 1) == ZCMDBUF_OK);
    assert(zvisdraw_emit(&enc, batches, 2, 0, 40, 0) == ZCMDBUF_ERROR_INDEX_UNBOUND);
    assert(zcmdbuf_encoder_emit(&enc, ZCMDBUF_OP_BIND_IB,
                                (uint32_t[]){24, 0, 4}, 3) == ZCMDBUF_OK);
    size_t prefix = enc.length;
    assert(zvisdraw_emit(&enc, batches, 2, 0, 39, 0) == ZCMDBUF_ERROR_BUFFER_BOUNDS);
    assert(enc.length == prefix && !enc.state.pipeline_bound && enc.error == ZCMDBUF_OK);
    batches[1].first = UINT32_MAX;
    assert(zvisdraw_emit(&enc, batches, 2, 0, UINT32_MAX, 0) == ZCMDBUF_ERROR_OVERFLOW);
    batches[1].first = 1;
    assert(zvisdraw_emit(&enc, batches, 2, 0, 40, 0) == ZCMDBUF_OK);
    assert(zcmdbuf_encoder_emit(&enc, ZCMDBUF_OP_END_PASS, NULL, 0) == ZCMDBUF_OK);
    assert(zcmdbuf_validate(bytes, enc.length, NULL) == ZCMDBUF_OK);
}

static void test_rejections(void)
{
    zvisdraw_view view;
    zvisdraw_visibility mask[2] = {{.visible = true}, {.visible = true}};
    zvisdraw_stats stats;
    zrender_indirect_cmd draw;
    uint32_t level = 0;
    const struct zmsh_meshlet bad_sphere = {.bounds_radius = -1.f};
    const struct zmsh_meshlet ok_sphere = {.bounds_radius = 0.25f};
    const zvisdraw_candidate inverted[2] = {
        {.draw = {.min = {0, 0, 0}, .max = {1, 1, 1}}},
        {.draw = {.min = {2, 0, 0}, .max = {1, 1, 1}}},
    };
    const zvisdraw_candidate bad_msh = {.draw = {.min = {0, 0, 0}, .max = {1, 1, 1}}, .meshlet = &bad_sphere};
    const zvisdraw_candidate late_oob[2] = {
        {.draw = {.min = {0, 0, 0}, .max = {1, 1, 1}}, .batch = 0},
        {.draw = {.min = {0, 0, 0}, .max = {1, 1, 1}}, .batch = 2},
    };
    const zvisdraw_candidate in_bounds = {.draw = {.min = {0, 0, 0}, .max = {1, 1, 1}}, .batch = 1};
    zvisdraw_batch unsorted[] = {{.pipeline = 2, .material = 0, .count = 9}, {.pipeline = 1, .material = 0, .count = 8}};
    zvisdraw_batch dup[] = {{.pipeline = 1, .material = 3, .count = 7}, {.pipeline = 1, .material = 3, .count = 6}};
    zvisdraw_batch valid[] = {{.pipeline = 1, .material = 0, .count = 5}, {.pipeline = 1, .material = 1, .count = 4}};
    const struct zml_lod_level bad_lod[] = {{0, 12, 0}, {12, 6, 0.2f}, {18, 3, 0.1f}};
    assert(!zvisdraw_view_init(&view, identity_vp, (struct zmsh_vec3){NAN, 0, 0}));
    assert(zvisdraw_view_init(&view, identity_vp, (struct zmsh_vec3){0}));
    assert(!zvisdraw_classify(&view, NULL, inverted, 2, mask));
    assert(mask[0].visible && mask[1].visible);
    assert(!zvisdraw_classify(&view, NULL, &bad_msh, 1, mask));
    assert(zvisdraw_classify(&view, NULL, &in_bounds, 1, mask));
    mask[0].visible = true;
    assert(!zvisdraw_compact(&view, NULL, &in_bounds, 1, mask, unsorted, 2, &draw, 1, &stats));
    assert(unsorted[0].count == 9 && mask[0].visible);
    assert(!zvisdraw_compact(&view, NULL, &in_bounds, 1, mask, dup, 2, &draw, 1, &stats));
    assert(dup[0].count == 7 && mask[0].visible);
    assert(zvisdraw_compact(&view, NULL, &in_bounds, 1, mask, valid, 2, &draw, 1, &stats));
    assert(stats.emitted == 1 && valid[1].count == 1);
    assert(zvisdraw_classify(&view, NULL, late_oob, 2, mask));
    mask[0].visible = true;
    valid[0].count = 5;
    assert(!zvisdraw_compact(&view, NULL, late_oob, 2, mask, valid, 2, &draw, 1, &stats));
    assert(valid[0].count == 5 && mask[0].visible);
    assert(!zvisdraw_meshlet_lod(&level, &view, &ok_sphere, bad_lod, 3, 100, 20));
}

int main(void)
{
    static scene fixture;
    assert(strstr(zvisdraw_pages_glsl(), "#version 450") == zvisdraw_pages_glsl());
    zvisdraw_stats stats;
    uint64_t digest = run_scene(&fixture, false, &stats);
    assert(run_scene(&fixture, true, &stats) == digest);
    test_projection();
    test_spheres();
    test_lod();
    test_capacity();
    test_emit_failure();
    test_rejections();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
