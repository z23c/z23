/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMATGRAPH_SCENARIOS_H
#define ZMATGRAPH_SCENARIOS_H

#include "zmatgraph/zmatgraph.h"

#define SCALAR(number) { .op = ZMG_CONST, .type = ZMG_SCALAR, .value = {{number}} }
#define RGBA(r, g, b) { .op = ZMG_CONST, .type = ZMG_VEC4, .value = {{r, g, b, 1}} }
#define ARRAY_COUNT(a) (sizeof(a) / sizeof((a)[0]))

enum {
    PAINT_TINT = 1, PAINT_ROUGHNESS, PAINT_UV, PAINT_NOISE, PAINT_FLAKE,
    PAINT_FLAKE_SCALE, PAINT_FLAKE_MASK, PAINT_COLOR, PAINT_METALLIC,
    PAINT_IOR, PAINT_COAT, PAINT_COAT_ROUGHNESS
};
static const zmg_node paint_nodes[] = {
    { .op = ZMG_PARAM, .type = ZMG_VEC4, .slot = 0, .value = {{.5, .125, .0625, 1}} },
    { .op = ZMG_PARAM, .type = ZMG_SCALAR, .slot = 1, .value = {{.25}} },
    { .op = ZMG_UV, .type = ZMG_VEC2 },
    { .op = ZMG_NOISE, .type = ZMG_SCALAR, .input = {PAINT_UV}, .slot = 23 },
    RGBA(.75, .75, .75),
    SCALAR(.125),
    { .op = ZMG_MUL, .type = ZMG_SCALAR, .input = {PAINT_NOISE, PAINT_FLAKE_SCALE} },
    { .op = ZMG_LERP, .type = ZMG_VEC4, .input = {PAINT_TINT, PAINT_FLAKE, PAINT_FLAKE_MASK} },
    SCALAR(.625),
    SCALAR(1.5),
    SCALAR(1.0),
    SCALAR(.125),
    { .op = ZMG_OUTPUT, .type = ZMG_SURFACE,
      .input = {[ZMG_BASE_COLOR] = PAINT_COLOR, [ZMG_METALLIC] = PAINT_METALLIC,
                [ZMG_ROUGHNESS] = PAINT_ROUGHNESS, [ZMG_IOR] = PAINT_IOR,
                [ZMG_CLEARCOAT] = PAINT_COAT, [ZMG_CLEARCOAT_ROUGHNESS] = PAINT_COAT_ROUGHNESS} }
};
static const zmg_override paint_red[] = {
    { .slot = 0, .type = ZMG_VEC4, .value = {{.625, .0625, .03125, 1}} },
    { .slot = 1, .type = ZMG_SCALAR, .value = {{.1875}} }
};
static const zmg_override paint_blue[] = {
    { .slot = 0, .type = ZMG_VEC4, .value = {{.03125, .125, .625, 1}} },
    { .slot = 1, .type = ZMG_SCALAR, .value = {{.375}} }
};

enum {
    MASONRY_DRY_COLOR = 1, MASONRY_WET_COLOR, MASONRY_DRY_ROUGHNESS,
    MASONRY_WET_ROUGHNESS, MASONRY_WETNESS, MASONRY_COLOR, MASONRY_ROUGHNESS
};
static const zmg_node masonry_nodes[] = {
    RGBA(.5, .25, .125),
    RGBA(.25, .125, .0625),
    SCALAR(.875),
    SCALAR(.375),
    { .op = ZMG_PARAM, .type = ZMG_SCALAR, .slot = 0, .value = {{0}} },
    { .op = ZMG_LERP, .type = ZMG_VEC4,
      .input = {MASONRY_DRY_COLOR, MASONRY_WET_COLOR, MASONRY_WETNESS} },
    { .op = ZMG_LERP, .type = ZMG_SCALAR,
      .input = {MASONRY_DRY_ROUGHNESS, MASONRY_WET_ROUGHNESS, MASONRY_WETNESS} },
    { .op = ZMG_OUTPUT, .type = ZMG_SURFACE,
      .input = {[ZMG_BASE_COLOR] = MASONRY_COLOR, [ZMG_ROUGHNESS] = MASONRY_ROUGHNESS} }
};
static const zmg_override masonry_wet[] = {
    { .slot = 0, .type = ZMG_SCALAR, .value = {{.75}} }
};

enum { GLASS_COLOR = 1, GLASS_IOR, GLASS_TRANSMISSION, GLASS_ROUGHNESS };
static const zmg_node glass_nodes[] = {
    RGBA(.375, .75, .625),
    { .op = ZMG_PARAM, .type = ZMG_SCALAR, .slot = 0, .value = {{1.52}} },
    SCALAR(.9),
    SCALAR(.0625),
    { .op = ZMG_OUTPUT, .type = ZMG_SURFACE,
      .input = {[ZMG_BASE_COLOR] = GLASS_COLOR, [ZMG_IOR] = GLASS_IOR,
                [ZMG_TRANSMISSION] = GLASS_TRANSMISSION, [ZMG_ROUGHNESS] = GLASS_ROUGHNESS} }
};
#undef SCALAR
#undef RGBA

static const zmg_context scene_context = {
    .uv = {.1875, .375},
    .world_pos = {.25, .5, .75},
    .world_normal = {0, 0, 1},
    .view_dir = {0, 0, 1}
};

enum scenario {
    SCENE_PAINT_RED, SCENE_PAINT_BLUE, SCENE_MASONRY_DRY, SCENE_MASONRY_WET,
    SCENE_GLASS, SCENE_COUNT
};
static const struct {
    const char *label;
    const zmg_node *nodes;
    size_t node_count;
    const zmg_override *overrides;
    size_t override_count;
} scene_cases[SCENE_COUNT] = {
    { "Red automotive paint", paint_nodes, ARRAY_COUNT(paint_nodes), paint_red, ARRAY_COUNT(paint_red) },
    { "Blue automotive paint", paint_nodes, ARRAY_COUNT(paint_nodes), paint_blue, ARRAY_COUNT(paint_blue) },
    { "Dry masonry", masonry_nodes, ARRAY_COUNT(masonry_nodes), NULL, 0 },
    { "Wet masonry", masonry_nodes, ARRAY_COUNT(masonry_nodes), masonry_wet, ARRAY_COUNT(masonry_wet) },
    { "Tinted glass", glass_nodes, ARRAY_COUNT(glass_nodes), NULL, 0 }
};

typedef struct {
    zmg_result result;
    uint64_t key;
} scene_output;

static inline enum zcontract_err scene_run(scene_output results[SCENE_COUNT], size_t *current)
{
    zmg_graph graph = {0};
    zmg_workspace work = {0};
    const zmg_node *previous = NULL;
    for (*current = 0; *current < SCENE_COUNT; ++*current) {
        size_t i = *current;
        if (scene_cases[i].nodes != previous) {
            enum zcontract_err err = zmg_compile(scene_cases[i].nodes, scene_cases[i].node_count, &graph);
            if (err != ZCONTRACT_OK) return err;
            previous = scene_cases[i].nodes;
        }
        zmg_instance instance;
        enum zcontract_err err = zmg_instance_init(&graph, scene_cases[i].overrides,
                                                    scene_cases[i].override_count, &instance);
        if (err != ZCONTRACT_OK) return err;
        err = zmg_eval(&graph, &instance, &scene_context, &work, &results[i].result);
        if (err != ZCONTRACT_OK) return err;
        results[i].key = instance.graph->pipeline_key;
    }
    return ZCONTRACT_OK;
}

/* Quantize evaluated fixture channels to 1e-4 and encode signed values in
 * little-endian order. No struct padding, float bytes, or backend keys enter. */
static inline void scene_digest_number(struct zcontract_digest *digest, double value)
{
    double scaled = value * 10000;
    uint32_t word = (uint32_t)(int32_t)(scaled + (scaled < 0 ? -.5 : .5));
    uint8_t bytes[4] = {(uint8_t)word, (uint8_t)(word >> 8),
                        (uint8_t)(word >> 16), (uint8_t)(word >> 24)};
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

static inline uint64_t scene_digest(const scene_output results[SCENE_COUNT])
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (size_t i = 0; i < SCENE_COUNT; ++i) {
        const zmg_result *r = &results[i].result;
        const double values[] = {
            r->pbr.base_color[0], r->pbr.base_color[1], r->pbr.base_color[2], r->pbr.base_color[3],
            r->pbr.metallic, r->pbr.roughness, r->pbr.reflectance,
            r->ior, r->dielectric_f0, r->clearcoat, r->clearcoat_roughness,
            r->clearcoat_f0, r->subsurface, r->transmission, r->anisotropy,
            r->diffuse_weight.x, r->diffuse_weight.y, r->diffuse_weight.z,
            r->specular_weight.x, r->specular_weight.y, r->specular_weight.z,
            r->subsurface_weight.x, r->subsurface_weight.y, r->subsurface_weight.z,
            r->transmission_weight.x, r->transmission_weight.y, r->transmission_weight.z
        };
        for (size_t j = 0; j < ARRAY_COUNT(values); ++j)
            scene_digest_number(&digest, values[j]);
    }
    return zcontract_digest_finish(&digest);
}
#endif
