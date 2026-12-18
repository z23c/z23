/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmaterialedit/zmaterialedit.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition) do {                                               \
    if (!(condition)) {                                                     \
        fprintf(stderr, "line %d: %s\n", __LINE__, #condition);              \
        return false;                                                       \
    }                                                                       \
} while (0)

static const zme_node checker = {
    .kind = ZME_SCALAR, .even = {1, 0, 0}, .odd = {0.6, 0, 0}, .cells = 4
};

static const uint32_t graph_fields = ZME_CHANGED_NODES | ZME_CHANGED_LINKS;
static const uint32_t finish_fields =
    ZME_CHANGED_ROUGHNESS | ZME_CHANGED_ALBEDO | ZME_CHANGED_EMISSIVE;

static bool finite_radiance(const zme_preview *preview)
{
    for (unsigned y = 0; y < ZME_SIDE; ++y)
        for (unsigned x = 0; x < ZME_SIDE; ++x)
            for (unsigned c = 0; c < 3; ++c) {
                float radiance = preview->radiance[y][x][c];
                CHECK(isfinite(radiance) && radiance >= 0);
            }
    return true;
}

static bool begin_edit(zme_session *session)
{
    CHECK(zme_init_preset(session, ZMAT_PRESET_STEEL) == ZME_OK);
    const uint64_t steel = zme_viewport(session)->digest;
    CHECK(zme_committed(session)->material.pbr.metallic == 1.0f);
    CHECK(zme_stage_preset(session, ZMAT_PRESET_WOOD) == ZME_OK);
    CHECK(zme_viewport(session)->digest != steel);
    CHECK(zme_committed(session)->material.pbr.metallic == 1.0f);
    CHECK(zme_commit(session) == ZME_OK);
    CHECK(zme_committed(session)->material.pbr.metallic == 0.0f);
    return true;
}

static bool set_graph(zme_session *session, unsigned *node)
{
    zme_diff diff;
    CHECK(zme_add_node(session, &checker, node) == ZME_OK);
    CHECK(zme_get_diff(session, &diff) == ZME_OK);
    CHECK(diff.changed_field_mask == ZME_CHANGED_NODES);
    const uint64_t unlinked = zme_viewport(session)->digest;
    CHECK(zme_connect(session, *node, ZME_MATERIAL, ZME_ROUGHNESS) == ZME_OK);
    CHECK(zme_get_diff(session, &diff) == ZME_OK);
    CHECK(diff.changed_field_mask == graph_fields);
    CHECK(diff.before.channels[ZME_ROUGHNESS] == ZME_DISCONNECTED);
    CHECK(diff.after.channels[ZME_ROUGHNESS] == *node);
    const uint64_t linked = zme_viewport(session)->digest;
    CHECK(linked != unlinked);
    CHECK(zme_connect(session, ZME_MATERIAL, *node, ZME_ROUGHNESS) == ZME_CYCLE);
    CHECK(zme_staged(session)->inputs[*node - 1] == ZME_DISCONNECTED);
    CHECK(zme_viewport(session)->digest == linked);
    return true;
}

static bool set_finish(zme_session *session)
{
    const float drags[] = {0.71f, 0.70f, 0.69f};
    const unsigned center = ZME_SIDE / 2;
    for (size_t i = 0; i < sizeof drags / sizeof *drags; ++i) {
        const uint64_t before = zme_viewport(session)->digest;
        const float sample = zme_viewport(session)->radiance[center][center][0];
        CHECK(zme_stage_scalar(session, ZME_ROUGHNESS, drags[i]) == ZME_OK);
        CHECK(zme_staged(session)->material.pbr.roughness == drags[i]);
        CHECK(zme_committed(session)->material.pbr.roughness == 0.72f);
        CHECK(zme_viewport(session)->digest != before);
        CHECK(fabsf(zme_viewport(session)->radiance[center][center][0] - sample) < 0.01f);
    }
    const zrc_vec3 tint = {0.55, 0.35, 0.20};
    CHECK(zme_stage_color(session, ZME_ALBEDO, ZRC_SRGB, tint) == ZME_OK);
    const float *albedo = zme_staged(session)->material.pbr.base_color;
    CHECK(fabs(albedo[0] - zmat_srgb_decode(tint.x)) < 1e-6);
    CHECK(fabs(albedo[1] - zmat_srgb_decode(tint.y)) < 1e-6);
    CHECK(fabs(albedo[2] - zmat_srgb_decode(tint.z)) < 1e-6);
    const float before_emissive = zme_viewport(session)->radiance[center][center][0];
    CHECK(zme_stage_color(session, ZME_EMISSIVE, ZRC_REC709,
                          (zrc_vec3){0.12, 0.06, 0.03}) == ZME_OK);
    CHECK(zme_viewport(session)->radiance[center][center][0] > before_emissive);
    return finite_radiance(zme_viewport(session));
}

static bool finish_diff(const zme_session *session)
{
    zme_diff diff;
    CHECK(zme_get_diff(session, &diff) == ZME_OK);
    CHECK(diff.changed_field_mask == (graph_fields | finish_fields));
    CHECK(diff.before.material.pbr.roughness == 0.72f);
    CHECK(diff.after.material.pbr.roughness == 0.69f);
    CHECK(diff.before.material.pbr.base_color[0] == 0.32f);
    CHECK(diff.after.material.pbr.base_color[0] != diff.before.material.pbr.base_color[0]);
    CHECK(diff.before.material.pbr.emissive[0] == 0.0f);
    CHECK(diff.after.material.pbr.emissive[0] == 0.12f);
    return true;
}

static bool restore_edit(zme_session *session, unsigned node,
                         const zme_preview *wood, const zme_preview *edited)
{
    zme_diff diff;
    CHECK(zme_commit(session) == ZME_OK);
    CHECK(zme_get_diff(session, &diff) == ZME_OK);
    CHECK(diff.changed_field_mask == 0);
    CHECK(zme_committed(session)->material.pbr.roughness == 0.69f);
    CHECK(zme_undo(session) == ZME_OK);
    CHECK(zme_committed(session)->material.pbr.roughness == 0.72f);
    CHECK(zme_committed(session)->channels[ZME_ROUGHNESS] == ZME_DISCONNECTED);
    CHECK(zme_viewport(session)->digest == wood->digest);
    CHECK(memcmp(zme_viewport(session)->radiance, wood->radiance, sizeof wood->radiance) == 0);
    CHECK(zme_redo(session) == ZME_OK);
    CHECK(zme_committed(session)->material.pbr.roughness == 0.69f);
    CHECK(zme_committed(session)->channels[ZME_ROUGHNESS] == node);
    CHECK(zme_viewport(session)->digest == edited->digest);
    CHECK(memcmp(zme_viewport(session)->radiance, edited->radiance, sizeof edited->radiance) == 0);
    return true;
}

static bool edit_workflow(uint64_t *digest)
{
    zme_session session;
    unsigned node;
    CHECK(begin_edit(&session));
    const zme_preview wood = *zme_viewport(&session);
    CHECK(set_graph(&session, &node));
    CHECK(set_finish(&session));
    CHECK(finish_diff(&session));
    CHECK(zme_undo(&session) == ZME_PENDING);
    const zme_preview edited = *zme_viewport(&session);
    CHECK(restore_edit(&session, node, &wood, &edited));
    *digest = edited.digest;
    return true;
}

static bool guardrails(void)
{
    zme_session session;
    CHECK(zme_init_preset(&session, ZMAT_PRESET_WOOD) == ZME_OK);
    const uint64_t wood = zme_viewport(&session)->digest;
    CHECK(zme_stage_scalar(&session, ZME_ROUGHNESS, NAN) == ZME_RANGE);
    CHECK(zme_stage_scalar(&session, ZME_ROUGHNESS, -0.1f) == ZME_RANGE);
    CHECK(zme_stage_scalar(&session, ZME_ROUGHNESS, 0.03f) == ZME_RANGE);
    CHECK(zme_stage_scalar(&session, ZME_METALLIC, 1.01f) == ZME_RANGE);
    CHECK(zme_viewport(&session)->digest == wood);
    zme_diff diff;
    CHECK(zme_get_diff(&session, &diff) == ZME_OK);
    CHECK(diff.changed_field_mask == 0);
    CHECK(zme_stage_color(&session, ZME_ALBEDO, ZRC_REC709,
                          (zrc_vec3){0.005, 0.005, 0.005}) == ZME_OK);
    CHECK((zme_viewport(&session)->warnings & ZME_WARN_DIELECTRIC_LUMINANCE) != 0);
    CHECK(finite_radiance(zme_viewport(&session)));
    CHECK(zme_discard(&session) == ZME_OK);
    CHECK(zme_viewport(&session)->digest == wood);
    CHECK(zme_init_preset(&session, ZMAT_PRESET_WATER) == ZME_OK);
    CHECK(zme_committed(&session)->material.pbr.roughness == 0.04f);
    return true;
}

static bool color_boundaries(void)
{
    zme_session session;
    CHECK(zme_init_preset(&session, ZMAT_PRESET_WOOD) == ZME_OK);
    CHECK(zme_stage_color(&session, ZME_ALBEDO, ZRC_REC2020, (zrc_vec3){1, 1, 1}) == ZME_OK);
    CHECK(zme_stage_color(&session, ZME_ALBEDO, ZRC_ACESCG, (zrc_vec3){1, 1, 1}) == ZME_OK);
    CHECK(zme_staged(&session)->material.pbr.base_color[0] == 1.0f);
    CHECK(zme_stage_color(&session, ZME_ALBEDO, ZRC_REC2020, (zrc_vec3){1, 0, 0}) == ZME_RANGE);
    CHECK(zme_stage_color(&session, ZME_EMISSIVE, ZRC_REC709, (zrc_vec3){INFINITY, 0, 0}) == ZME_RANGE);
    CHECK(zme_stage_color(&session, ZME_ALBEDO, ZRC_REC709, (zrc_vec3){0.02, 0.02, 0.02}) == ZME_OK);
    CHECK(zme_viewport(&session)->warnings == 0);
    return true;
}

enum { TEXTURE_SET = 1, TEXTURE_BINDING = 3 };

static const struct zshader_module shader_pair[] = {
    {
        .reflection = {.execution_model = ZSHADER_VERTEX, .entry_id = 1, .bound = 8},
        .layout = {.stages = ZSHADER_STAGE_VERT}
    },
    {
        .reflection = {.execution_model = ZSHADER_FRAGMENT, .entry_id = 1, .bound = 8,
                       .binding_count = 1, .bindings = {{TEXTURE_SET, TEXTURE_BINDING, 2}}},
        .layout = {.stages = ZSHADER_STAGE_FRAG, .count = 1,
                   .bindings = {{TEXTURE_SET, TEXTURE_BINDING, ZSHADER_SAMPLED_IMAGE,
                                 1, ZSHADER_STAGE_FRAG}}}
    }
};

static bool binding_rejections(zme_session *session, unsigned node)
{
    struct zshader_module invalid[2] = {shader_pair[0], shader_pair[1]};
    invalid[1].reflection.execution_model = ZSHADER_VERTEX;
    CHECK(zme_bind_texture(session, node, invalid, 2, TEXTURE_SET, TEXTURE_BINDING,
                           ZSHADER_SAMPLED_IMAGE) == ZME_BINDING);
    invalid[1] = shader_pair[1];
    ++invalid[1].reflection.bindings[0].binding;
    CHECK(zme_bind_texture(session, node, invalid, 2, TEXTURE_SET, TEXTURE_BINDING,
                           ZSHADER_SAMPLED_IMAGE) == ZME_BINDING);
    invalid[1] = shader_pair[1];
    invalid[1].reflection.bindings[0].id = 0;
    CHECK(zme_bind_texture(session, node, invalid, 2, TEXTURE_SET, TEXTURE_BINDING,
                           ZSHADER_SAMPLED_IMAGE) == ZME_BINDING);
    CHECK(zme_bind_texture(session, node, shader_pair, 2, TEXTURE_SET, TEXTURE_BINDING,
                           ZSHADER_COMBINED_IMAGE_SAMPLER) == ZME_BINDING);
    CHECK(!zme_staged(session)->slots[node - 1].bound);
    return true;
}

static bool reflected_binding(void)
{
    zme_session session;
    unsigned node;
    CHECK(zme_init_preset(&session, ZMAT_PRESET_WOOD) == ZME_OK);
    CHECK(zme_add_node(&session, &checker, &node) == ZME_OK);
    CHECK(zme_commit(&session) == ZME_OK);
    CHECK(binding_rejections(&session, node));
    CHECK(zme_bind_texture(&session, node, shader_pair, 2, TEXTURE_SET, TEXTURE_BINDING,
                           ZSHADER_SAMPLED_IMAGE) == ZME_OK);
    zme_diff diff;
    CHECK(zme_get_diff(&session, &diff) == ZME_OK);
    CHECK(diff.changed_field_mask == ZME_CHANGED_TEXTURE_SLOTS);
    CHECK(!diff.before.slots[node - 1].bound);
    CHECK(diff.after.slots[node - 1].bound);
    CHECK(diff.after.slots[node - 1].set == TEXTURE_SET);
    CHECK(diff.after.slots[node - 1].binding == TEXTURE_BINDING);
    CHECK(diff.after.slots[node - 1].type == ZSHADER_SAMPLED_IMAGE);
    CHECK(zme_unbind_texture(&session, node) == ZME_OK);
    CHECK(zme_get_diff(&session, &diff) == ZME_OK);
    CHECK(diff.changed_field_mask == 0);
    return true;
}

static bool graph_capacity(void)
{
    zme_session session;
    CHECK(zme_init_preset(&session, ZMAT_PRESET_WOOD) == ZME_OK);
    unsigned node = ZME_DISCONNECTED;
    for (unsigned i = 0; i < ZME_MAX_NODES; ++i)
        CHECK(zme_add_node(&session, &checker, &node) == ZME_OK);
    const unsigned last = node;
    CHECK(zme_add_node(&session, &checker, &node) == ZME_CAPACITY);
    CHECK(zme_remove_node(&session, last) == ZME_OK);
    CHECK(zme_add_node(&session, &checker, &node) == ZME_OK);
    return true;
}

static bool graph_types(void)
{
    zme_session session;
    CHECK(zme_init_preset(&session, ZMAT_PRESET_STEEL) == ZME_OK);
    const zme_node rgb = {.kind = ZME_RGB, .even = {0.2, 0.4, 1}, .odd = {1, 0.4, 0.2}, .cells = 4};
    unsigned scalar, color;
    CHECK(zme_add_node(&session, &checker, &scalar) == ZME_OK);
    CHECK(zme_add_node(&session, &rgb, &color) == ZME_OK);
    CHECK(zme_connect(&session, color, ZME_MATERIAL, ZME_ROUGHNESS) == ZME_TYPE);
    CHECK(zme_connect(&session, scalar, color, ZME_ALBEDO) == ZME_TYPE);
    CHECK(zme_connect(&session, color, ZME_MATERIAL, ZME_ALBEDO) == ZME_OK);
    CHECK(zme_commit(&session) == ZME_OK);
    const uint64_t linked = zme_viewport(&session)->digest;
    CHECK(zme_remove_node(&session, color) == ZME_OK);
    CHECK(zme_staged(&session)->channels[ZME_ALBEDO] == ZME_DISCONNECTED);
    CHECK(zme_viewport(&session)->digest != linked);
    CHECK(zme_discard(&session) == ZME_OK);
    CHECK(zme_viewport(&session)->digest == linked);
    /* Non-roughness material channels cannot close a feedback loop. */
    CHECK(zme_connect(&session, scalar, ZME_MATERIAL, ZME_METALLIC) == ZME_OK);
    CHECK(zme_connect(&session, ZME_MATERIAL, scalar, ZME_ROUGHNESS) == ZME_OK);
    /* Multi-hop cycle through roughness must still be rejected. */
    unsigned scalar2;
    CHECK(zme_add_node(&session, &checker, &scalar2) == ZME_OK);
    CHECK(zme_connect(&session, scalar, scalar2, ZME_ROUGHNESS) == ZME_OK);
    CHECK(zme_connect(&session, scalar2, ZME_MATERIAL, ZME_ROUGHNESS) == ZME_CYCLE);
    /* Node updates enforce kind preservation. */
    zme_node updated = checker;
    updated.odd.x = 0.7;
    CHECK(zme_update_node(&session, scalar, &updated) == ZME_OK);
    CHECK(zme_update_node(&session, scalar, &rgb) == ZME_TYPE);
    return true;
}

static bool history_capacity(void)
{
    zme_session session;
    CHECK(zme_init_preset(&session, ZMAT_PRESET_STEEL) == ZME_OK);
    for (unsigned i = 0; i < ZME_HISTORY; ++i) {
        CHECK(zme_stage_scalar(&session, ZME_ROUGHNESS, 0.25f + (float)i / 100.0f) == ZME_OK);
        CHECK(zme_commit(&session) == ZME_OK);
    }
    CHECK(zme_stage_scalar(&session, ZME_ROUGHNESS, 0.8f) == ZME_OK);
    CHECK(zme_commit(&session) == ZME_CAPACITY);
    CHECK(zme_staged(&session)->material.pbr.roughness == 0.8f);
    CHECK(zme_committed(&session)->material.pbr.roughness != 0.8f);
    CHECK(zme_clear_history(&session) == ZME_OK);
    CHECK(zme_commit(&session) == ZME_OK);
    CHECK(zme_undo(&session) == ZME_OK);
    CHECK(zme_undo(&session) == ZME_EMPTY);
    return true;
}

static bool null_arguments(void)
{
    zme_session session = {0};
    zme_diff diff;
    CHECK(zme_init_preset(nullptr, ZMAT_PRESET_STEEL) == ZME_ARGUMENT);
    CHECK(zme_init(&session, nullptr) == ZME_ARGUMENT);
    CHECK(zme_viewport(&session) == nullptr);
    CHECK(zme_committed(nullptr) == nullptr);
    CHECK(zme_staged(nullptr) == nullptr);
    CHECK(zme_get_diff(nullptr, &diff) == ZME_ARGUMENT);
    CHECK(zme_init_preset(&session, ZMAT_PRESET_WOOD) == ZME_OK);
    CHECK(zme_get_diff(&session, nullptr) == ZME_ARGUMENT);
    unsigned node;
    CHECK(zme_add_node(&session, &checker, &node) == ZME_OK);
    CHECK(zme_bind_texture(&session, node, nullptr, 2, TEXTURE_SET, TEXTURE_BINDING,
                           ZSHADER_SAMPLED_IMAGE) == ZME_ARGUMENT);
    return true;
}

static bool custom_history(void)
{
    zme_session session;
    zme_material custom = {.ior = 1.7f, .clearcoat = 0.4f};
    CHECK(zmat_pbr_preset(ZMAT_PRESET_CONCRETE, &custom.pbr));
    CHECK(zme_init(&session, &custom) == ZME_OK);
    CHECK(zme_stage_scalar(&session, ZME_IOR, 1.6f) == ZME_OK);
    CHECK(zme_commit(&session) == ZME_OK);
    CHECK(zme_undo(&session) == ZME_OK);
    CHECK(zme_committed(&session)->material.ior == custom.ior);
    CHECK(zme_stage_scalar(&session, ZME_CLEARCOAT, 0.1f) == ZME_OK);
    CHECK(zme_commit(&session) == ZME_OK);
    CHECK(zme_redo(&session) == ZME_EMPTY);
    CHECK(zmat_pbr_validate(&zme_committed(&session)->material.pbr));
    return finite_radiance(zme_viewport(&session));
}

int main(void)
{
    uint64_t digest;
    if (!edit_workflow(&digest) || !guardrails() || !color_boundaries() || !reflected_binding() ||
        !graph_capacity() || !graph_types() || !history_capacity() ||
        !null_arguments() || !custom_history())
        return 1;
    printf("%016" PRIx64 "\n", digest);
    const uint64_t golden = UINT64_C(0xaed65ef577de0139);
    return digest != golden;
}
