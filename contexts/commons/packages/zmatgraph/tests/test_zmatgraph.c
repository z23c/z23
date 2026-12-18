/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenarios.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void check_near(double actual, double expected)
{
    if (fabs(actual - expected) <= 1e-6) return;
    fprintf(stderr, "Expected %.9g, got %.9g\n", expected, actual);
    assert(false);
}

static void check_energy(const zmg_result *r)
{
    const double weights[][4] = {
        {r->diffuse_weight.x, r->specular_weight.x, r->subsurface_weight.x, r->transmission_weight.x},
        {r->diffuse_weight.y, r->specular_weight.y, r->subsurface_weight.y, r->transmission_weight.y},
        {r->diffuse_weight.z, r->specular_weight.z, r->subsurface_weight.z, r->transmission_weight.z}
    };
    for (size_t i = 0; i < ARRAY_COUNT(weights); ++i) {
        double sum = 0;
        for (size_t lobe = 0; lobe < ARRAY_COUNT(weights[i]); ++lobe) {
            assert(weights[i][lobe] >= 0);
            sum += weights[i][lobe];
        }
        assert(sum <= 1.0 + 1e-12);
    }
}

static void check_paint(const scene_output results[SCENE_COUNT])
{
    const scene_output *red = &results[SCENE_PAINT_RED];
    const scene_output *blue = &results[SCENE_PAINT_BLUE];
    assert(red->key != 0);
    assert(red->key == blue->key);
    assert(red->result.pbr.base_color[0] > red->result.pbr.base_color[2]);
    assert(blue->result.pbr.base_color[2] > blue->result.pbr.base_color[0]);
    check_near(red->result.pbr.roughness, .1875);
    check_near(blue->result.pbr.roughness, .375);
    check_near(red->result.pbr.metallic, .625);
    check_near(red->result.ior, 1.5);
    check_near(red->result.clearcoat, 1.0);
    check_near(red->result.clearcoat_f0, .04);
    check_near(red->result.clearcoat_roughness, .125);
}

static void check_instance_isolation(void)
{
    zmg_graph graph = {0};
    zmg_workspace work;
    zmg_instance red, blue;
    zmg_result a, b, again;
    assert(zmg_compile(paint_nodes, ARRAY_COUNT(paint_nodes), &graph) == ZCONTRACT_OK);
    assert(zmg_instance_init(&graph, paint_red, ARRAY_COUNT(paint_red), &red) == ZCONTRACT_OK);
    assert(zmg_instance_init(&graph, paint_blue, ARRAY_COUNT(paint_blue), &blue) == ZCONTRACT_OK);
    assert(red.graph == blue.graph);
    assert(zmg_eval(&graph, &red, &scene_context, &work, &a) == ZCONTRACT_OK);
    assert(zmg_eval(&graph, &blue, &scene_context, &work, &b) == ZCONTRACT_OK);
    assert(zmg_eval(&graph, &red, &scene_context, &work, &again) == ZCONTRACT_OK);
    assert(a.pbr.roughness != b.pbr.roughness);
    assert(a.pbr.base_color[0] != b.pbr.base_color[0]);
    assert(a.pbr.roughness == again.pbr.roughness);
    assert(memcmp(a.pbr.base_color, again.pbr.base_color, sizeof a.pbr.base_color) == 0);
}

static void check_masonry(const scene_output results[SCENE_COUNT])
{
    const scene_output *dry = &results[SCENE_MASONRY_DRY];
    const scene_output *wet = &results[SCENE_MASONRY_WET];
    assert(dry->key != 0);
    assert(dry->key == wet->key);
    for (size_t channel = 0; channel < 3; ++channel)
        assert(wet->result.pbr.base_color[channel] < dry->result.pbr.base_color[channel]);
    check_near(wet->result.pbr.base_color[0], .3125);
    check_near(wet->result.pbr.roughness, .5);
    check_near(dry->result.pbr.roughness, .875);
}

static void check_glass(const scene_output results[SCENE_COUNT])
{
    const zmg_result *glass = &results[SCENE_GLASS].result;
    assert(results[SCENE_GLASS].key != results[SCENE_PAINT_RED].key);
    assert(results[SCENE_GLASS].key != results[SCENE_MASONRY_DRY].key);
    check_near(glass->ior, 1.52);
    check_near(glass->transmission, .9);
    check_near(glass->dielectric_f0, (.52 / 2.52) * (.52 / 2.52));
    assert(glass->transmission_weight.y > glass->transmission_weight.x);
    check_near(glass->pbr.metallic, 0);
}

static void check_grazing_glass(const zmg_result *facing)
{
    zmg_graph graph = {0};
    zmg_context context = scene_context;
    zmg_workspace work;
    zmg_result grazing;
    context.view_dir = (zrc_vec3){1, 0, 0};
    assert(zmg_compile(glass_nodes, ARRAY_COUNT(glass_nodes), &graph) == ZCONTRACT_OK);
    assert(zmg_eval(&graph, NULL, &context, &work, &grazing) == ZCONTRACT_OK);
    check_energy(&grazing);
    assert(grazing.specular_weight.y > facing->specular_weight.y);
    assert(grazing.transmission_weight.y < facing->transmission_weight.y);
}

static void check_compile_errors(void)
{
    const zmg_node cycle[] = {
        { .op = ZMG_ADD, .type = ZMG_SCALAR, .input = {1, 2} },
        { .op = ZMG_CONST, .type = ZMG_SCALAR, .value = {{.5}} },
        { .op = ZMG_OUTPUT, .type = ZMG_SURFACE, .input = {[ZMG_ROUGHNESS] = 1} }
    };
    zmg_graph graph = {0};
    assert(zmg_compile(glass_nodes, ARRAY_COUNT(glass_nodes), &graph) == ZCONTRACT_OK);
    uint64_t key = graph.pipeline_key;
    assert(zmg_compile(cycle, ARRAY_COUNT(cycle), &graph) == ZCONTRACT_CORRUPT);
    zmg_node broken[ARRAY_COUNT(glass_nodes)];
    memcpy(broken, glass_nodes, sizeof broken);
    broken[ARRAY_COUNT(broken) - 1].input[ZMG_IOR] = GLASS_COLOR;
    assert(zmg_compile(broken, ARRAY_COUNT(broken), &graph) == ZCONTRACT_INVALID_ARG);
    broken[ARRAY_COUNT(broken) - 1].input[ZMG_IOR] = GLASS_IOR;
    broken[GLASS_IOR - 1].value.v[0] = .75;
    assert(zmg_compile(broken, ARRAY_COUNT(broken), &graph) == ZCONTRACT_OUT_OF_RANGE);
    assert(graph.pipeline_key == key);
    assert(graph.ior_parameter != 0);
    assert(graph.nodes[graph.ior_parameter - 1].value.v[0] == 1.52);
}

static void check_override_errors(void)
{
    zmg_graph graph = {0};
    zmg_instance instance;
    assert(zmg_compile(glass_nodes, ARRAY_COUNT(glass_nodes), &graph) == ZCONTRACT_OK);
    assert(zmg_instance_init(&graph, NULL, 0, &instance) == ZCONTRACT_OK);
    const zmg_override bad[] = {
        { .slot = 0, .type = ZMG_SCALAR, .value = {{.75}} },
        { .slot = 0, .type = ZMG_SCALAR, .value = {{NAN}} },
        { .slot = 0, .type = ZMG_VEC4, .value = {{1, 1, 1, 1}} },
        { .slot = 0, .type = ZMG_SCALAR, .value = {{1.5}} },
        { .slot = 0, .type = ZMG_SCALAR, .value = {{1.6}} }
    };
    assert(zmg_instance_init(&graph, &bad[0], 1, &instance) == ZCONTRACT_OUT_OF_RANGE);
    assert(zmg_instance_init(&graph, &bad[1], 1, &instance) == ZCONTRACT_INVALID_ARG);
    assert(zmg_instance_init(&graph, &bad[2], 1, &instance) == ZCONTRACT_INVALID_ARG);
    assert(zmg_instance_init(&graph, &bad[3], 2, &instance) == ZCONTRACT_INVALID_ARG);
    assert(instance.graph == &graph);
    assert(instance.count == 0);
}

static void check_topology_key(void)
{
    zmg_graph graph = {0};
    zmg_node nodes[ARRAY_COUNT(masonry_nodes)];
    memcpy(nodes, masonry_nodes, sizeof nodes);
    assert(zmg_compile(nodes, ARRAY_COUNT(nodes), &graph) == ZCONTRACT_OK);
    uint64_t key = graph.pipeline_key;
    nodes[MASONRY_WETNESS - 1].value.v[0] = .75;
    assert(zmg_compile(nodes, ARRAY_COUNT(nodes), &graph) == ZCONTRACT_OK);
    assert(graph.pipeline_key == key);
    nodes[MASONRY_ROUGHNESS - 1].input[0] = MASONRY_WET_ROUGHNESS;
    assert(zmg_compile(nodes, ARRAY_COUNT(nodes), &graph) == ZCONTRACT_OK);
    assert(graph.pipeline_key != key);
}

static void check_canonical_key(void)
{
    zmg_graph graph = {0};
    zmg_node nodes[ARRAY_COUNT(glass_nodes) + 1];
    memcpy(nodes, glass_nodes, sizeof glass_nodes);
    assert(zmg_compile(nodes, ARRAY_COUNT(glass_nodes), &graph) == ZCONTRACT_OK);
    uint64_t key = graph.pipeline_key;
    nodes[0] = glass_nodes[ARRAY_COUNT(glass_nodes) - 1];
    nodes[0].input[ZMG_BASE_COLOR] = ARRAY_COUNT(glass_nodes);
    nodes[ARRAY_COUNT(glass_nodes) - 1] = glass_nodes[0];
    nodes[ARRAY_COUNT(glass_nodes)] = (zmg_node){
        .op = ZMG_CONST, .type = ZMG_SCALAR, .value = {{.25}}
    };
    assert(zmg_compile(nodes, ARRAY_COUNT(nodes), &graph) == ZCONTRACT_OK);
    assert(graph.pipeline_key == key);
    assert(graph.count == ARRAY_COUNT(glass_nodes));
}

static enum zcontract_err sample_texture(void *opaque, zcontract_handle handle,
                                         uint32_t slot, const double uv[2], zmg_value *rgba)
{
    const zcontract_handle *expected = opaque;
    if (handle != *expected) return ZCONTRACT_STALE_HANDLE;
    if (slot != 3) return ZCONTRACT_NOT_FOUND;
    *rgba = (zmg_value){{uv[0], uv[1], .25, 1}};
    return ZCONTRACT_OK;
}

static void check_runtime_texture(void)
{
    const zmg_node nodes[] = {
        { .op = ZMG_UV, .type = ZMG_VEC2 },
        { .op = ZMG_TEXTURE, .type = ZMG_VEC4, .input = {1}, .slot = 3 },
        { .op = ZMG_TEXTURE, .type = ZMG_SCALAR, .input = {1}, .slot = 3, .channel = 1 },
        { .op = ZMG_OUTPUT, .type = ZMG_SURFACE,
          .input = {[ZMG_BASE_COLOR] = 2, [ZMG_ROUGHNESS] = 3} }
    };
    zmg_graph graph = {0};
    zmg_context context = scene_context;
    zmg_workspace work;
    zmg_result result;
    zcontract_handle handle = zcontract_handle_pack(1, 1, 2);
    context.sample = sample_texture;
    context.sample_context = &handle;
    context.textures = handle;
    assert(zmg_compile(nodes, ARRAY_COUNT(nodes), &graph) == ZCONTRACT_OK);
    assert(graph.reflection.execution_model == ZSHADER_FRAGMENT);
    assert(graph.reflection.binding_count == 1);
    assert(graph.reflection.bindings[0].set == 0);
    assert(graph.reflection.bindings[0].binding == 4);
    assert(zmg_eval(&graph, NULL, &context, &work, &result) == ZCONTRACT_OK);
    check_near(result.pbr.base_color[0], context.uv[0]);
    check_near(result.pbr.base_color[1], context.uv[1]);
    check_near(result.pbr.roughness, context.uv[1]);
    context.textures = zcontract_handle_pack(1, 2, 2);
    assert(zmg_eval(&graph, NULL, &context, &work, &result) == ZCONTRACT_STALE_HANDLE);
    check_near(result.pbr.base_color[0], context.uv[0]);
}

static void check_triplanar(void)
{
    const zmg_node nodes[] = {
        { .op = ZMG_WORLD_POS, .type = ZMG_VEC3 },
        { .op = ZMG_WORLD_NORMAL, .type = ZMG_VEC3 },
        { .op = ZMG_TRIPLANAR, .type = ZMG_VEC4, .input = {1, 2}, .slot = 3 },
        { .op = ZMG_OUTPUT, .type = ZMG_SURFACE, .input = {[ZMG_BASE_COLOR] = 3} }
    };
    zmg_graph graph = {0};
    zmg_context context = scene_context;
    zmg_workspace work;
    zmg_result result;
    zcontract_handle handle = zcontract_handle_pack(1, 1, 2);
    context.world_normal = (zrc_vec3){1, 0, 1};
    context.sample = sample_texture;
    context.sample_context = &handle;
    context.textures = handle;
    assert(zmg_compile(nodes, ARRAY_COUNT(nodes), &graph) == ZCONTRACT_OK);
    assert(zmg_eval(&graph, NULL, &context, &work, &result) == ZCONTRACT_OK);
    check_near(result.pbr.base_color[0], .375);
    check_near(result.pbr.base_color[1], .625);
}

static void check_runtime_ior(void)
{
    const zmg_node nodes[] = {
        { .op = ZMG_CONST, .type = ZMG_SCALAR, .value = {{.375}} },
        { .op = ZMG_ADD, .type = ZMG_SCALAR, .input = {1, 1} },
        { .op = ZMG_OUTPUT, .type = ZMG_SURFACE, .input = {[ZMG_IOR] = 2} }
    };
    zmg_graph graph = {0};
    zmg_workspace work;
    zmg_result result = {.ior = 2};
    assert(zmg_compile(nodes, ARRAY_COUNT(nodes), &graph) == ZCONTRACT_OK);
    assert(zmg_eval(&graph, NULL, &scene_context, &work, &result) == ZCONTRACT_OUT_OF_RANGE);
    assert(result.ior == 2);
}

int main(void)
{
    scene_output scenes[SCENE_COUNT];
    size_t current;
    assert(scene_run(scenes, &current) == ZCONTRACT_OK);
    for (size_t i = 0; i < SCENE_COUNT; ++i) {
        assert(zmat_pbr_validate(&scenes[i].result.pbr));
        assert(zrc_material_valid(&scenes[i].result.material));
        check_energy(&scenes[i].result);
    }
    check_paint(scenes);
    check_masonry(scenes);
    check_glass(scenes);
    check_grazing_glass(&scenes[SCENE_GLASS].result);
    check_instance_isolation();
    check_compile_errors();
    check_override_errors();
    check_topology_key();
    check_canonical_key();
    check_runtime_texture();
    check_triplanar();
    check_runtime_ior();
    uint64_t digest = scene_digest(scenes);
    if (digest != UINT64_C(0x97be408b7f1fe831)) {
        fprintf(stderr, "Expected material digest 97be408b7f1fe831, got %016" PRIx64 "\n", digest);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
