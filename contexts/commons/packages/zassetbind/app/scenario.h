/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAB_SCENARIO_H
#define ZAB_SCENARIO_H

#include "fixture.h"
#include <math.h>
#include <stdio.h>

static zab_template zab_scenario_templates[1];
static zab_import_scratch zab_scenario_scratch;
static uint8_t zab_scenario_png_scratch[4096];
static uint8_t zab_scenario_scene_memory[65536];

#define ZAB_CHECK(condition)                                                                       \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "zassetbind acceptance failed at line %d\n", __LINE__);              \
            return false;                                                                          \
        }                                                                                          \
    } while (0)

static bool zab_near(float value, float expected)
{
    return fabsf(value - expected) < 1e-4f;
}

static void zab_mix_bytes(uint64_t *hash, const void *bytes, size_t length)
{
    const uint8_t *p = bytes;
    for (size_t i = 0; i < length; ++i)
        *hash = (*hash ^ p[i]) * UINT64_C(1099511628211);
}

static void zab_mix_u64(uint64_t *hash, uint64_t value)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (uint8_t)(value >> (8 * i));
    zab_mix_bytes(hash, bytes, sizeof bytes);
}

static void zab_mix_float(uint64_t *hash, float value)
{
    double scaled = (double)value * 1000000.0;
    int64_t quantized = (int64_t)(scaled + (scaled < 0 ? -0.5 : 0.5));
    uint64_t bits;
    memcpy(&bits, &quantized, sizeof bits);
    zab_mix_u64(hash, bits);
}

static void zab_mix_instance(const zab_instance *instance, uint64_t *hash)
{
    for (uint32_t i = 0; i < instance->vertex_count; ++i) {
        const zsk_vec3 *vectors[] = {instance->positions + i, instance->normals + i};
        for (unsigned j = 0; j < 2; ++j) {
            zab_mix_float(hash, vectors[j]->x);
            zab_mix_float(hash, vectors[j]->y);
            zab_mix_float(hash, vectors[j]->z);
        }
    }
    for (uint32_t i = 0; i < instance->asset->joint_count; ++i) {
        for (unsigned j = 0; j < 4; ++j)
            zab_mix_float(hash, instance->bones[i].rotation[j]);
        zab_mix_float(hash, instance->bones[i].translation.x);
        zab_mix_float(hash, instance->bones[i].translation.y);
        zab_mix_float(hash, instance->bones[i].translation.z);
    }
}

static void zab_mix_material(const zab_template *asset, uint64_t *hash)
{
    const zab_material *material = asset->storage.materials;
    for (unsigned i = 0; i < 4; ++i)
        zab_mix_float(hash, material->pbr.base_color[i]);
    for (unsigned i = 0; i < 3; ++i)
        zab_mix_float(hash, material->pbr.emissive[i]);
    zab_mix_float(hash, material->pbr.metallic);
    zab_mix_float(hash, material->pbr.roughness);
    zab_mix_float(hash, material->pbr.reflectance);
    zab_mix_float(hash, material->pbr.normal_scale);
    zab_mix_float(hash, material->pbr.ao_strength);
    zab_mix_float(hash, material->alpha_cutoff);
    zab_mix_u64(hash, material->alpha_mode);
    zab_mix_u64(hash, material->double_sided);
    const zab_texture *texture = asset->storage.textures;
    zab_mix_u64(hash, texture->width);
    zab_mix_u64(hash, texture->height);
    zab_mix_bytes(hash, texture->view.data, texture->view.size);
}

static zab_instance_desc zab_desc(struct zscene *scene, zsk_vec3 *positions,
                                  zsk_vec3 *normals)
{
    return (zab_instance_desc){.scene = scene,
                               .rotation = {0, 0, 0, 1},
                               .scale = {1, 1, 1},
                               .clip = 0,
                               .sample_mode = ZANIM_SAMPLE_CLAMP,
                               .positions = positions,
                               .normals = normals,
                               .vertex_capacity = 3};
}

static bool zab_mix_ktx2(uint64_t *hash)
{
    zab_test_fixture fixture;
    ZAB_CHECK(zab_fixture_make_ktx2(&fixture));
    zab_registry registry;
    ZAB_CHECK(zab_registry_init(&registry, zab_scenario_templates, 1));
    ZAB_CHECK(zab_import_scratch_init(&zab_scenario_scratch, zab_scenario_png_scratch,
                                      sizeof zab_scenario_png_scratch));
    zab_asset_id id;
    ZAB_CHECK(zab_import_glb(&registry, fixture.bytes, fixture.length,
                             &zab_scenario_scratch, &id));
    const zab_template *asset = zab_registry_get(&registry, id);
    ZAB_CHECK(asset && asset->texture_count == 1);
    const zab_texture *texture = asset->storage.textures;
    ZAB_CHECK(texture->kind == ZAB_TEXTURE_KTX2 && texture->container.level_count == 2);
    zab_mix_u64(hash, texture->container.format_id);
    zab_mix_u64(hash, texture->container.type_size);
    zab_mix_u64(hash, texture->container.width);
    zab_mix_u64(hash, texture->container.height);
    zab_mix_u64(hash, texture->container.level_count);
    for (uint32_t level = 0; level < texture->container.level_count; ++level) {
        zktx2_slice mip;
        ZAB_CHECK(zktx2_mip(&texture->container, level, &mip) == ZKTX2_OK);
        zab_mix_u64(hash, (uint64_t)(mip.data - texture->bytes));
        zab_mix_u64(hash, mip.size);
        zab_mix_u64(hash, mip.unpacked_size);
        zab_mix_bytes(hash, mip.data, mip.size);
    }
    return true;
}

static bool zab_step_case(uint64_t *hash)
{
    zab_test_fixture fixture;
    ZAB_CHECK(zab_fixture_make_animation(&fixture, ZASSETIO_STEP));
    zab_registry registry;
    ZAB_CHECK(zab_registry_init(&registry, zab_scenario_templates, 1));
    zab_asset_id id;
    ZAB_CHECK(zab_import_glb(&registry, fixture.bytes, fixture.length,
                             &zab_scenario_scratch, &id));
    const zab_template *asset = zab_registry_get(&registry, id);
    ZAB_CHECK(asset && asset->track_count == 1 && asset->channel_count == 0);
    ZAB_CHECK(asset->storage.tracks[0].interpolation == ZASSETIO_STEP);
    struct zscene scene;
    ZAB_CHECK(zscene_init(&scene, zab_scenario_scene_memory,
                          sizeof zab_scenario_scene_memory, 32, 128, 0));
    zsk_vec3 positions[3], normals[3];
    zab_instance_desc desc = zab_desc(&scene, positions, normals);
    desc.time = 0.5f;
    zab_instance instance;
    ZAB_CHECK(zab_instantiate(&registry, id, &desc, &instance));
    float position[3], rotation[4], scale[3];
    ZAB_CHECK(zscene_node_get_local_trs(&scene, zab_instance_node(&instance, 2),
                                        position, rotation, scale));
    ZAB_CHECK(zab_near(rotation[0], 0) && zab_near(rotation[1], 0) &&
              zab_near(rotation[2], 0) && zab_near(rotation[3], 1));
    zab_mix_instance(&instance, hash);
    ZAB_CHECK(zab_instance_destroy(&instance));
    return true;
}

static bool zab_cubic_case(uint64_t *hash)
{
    zab_test_fixture fixture;
    ZAB_CHECK(zab_fixture_make_animation(&fixture, ZASSETIO_CUBICSPLINE));
    zab_registry registry;
    ZAB_CHECK(zab_registry_init(&registry, zab_scenario_templates, 1));
    zab_asset_id id;
    ZAB_CHECK(zab_import_glb(&registry, fixture.bytes, fixture.length,
                             &zab_scenario_scratch, &id));
    const zab_template *asset = zab_registry_get(&registry, id);
    ZAB_CHECK(asset && asset->track_count == 1 && asset->channel_count == 0);
    const zab_track *track = asset->storage.tracks;
    ZAB_CHECK(track->interpolation == ZASSETIO_CUBICSPLINE && track->count == 3);
    ZAB_CHECK(zab_near(asset->storage.animation_floats[track->first_value + 8], 0.5f));
    ZAB_CHECK(zab_near(asset->storage.animation_floats[track->first_value + 12], -0.25f));
    struct zscene scene;
    ZAB_CHECK(zscene_init(&scene, zab_scenario_scene_memory,
                          sizeof zab_scenario_scene_memory, 32, 128, 0));
    zsk_vec3 positions[3], normals[3];
    zab_instance_desc desc = zab_desc(&scene, positions, normals);
    desc.time = 0.5f;
    zab_instance instance;
    ZAB_CHECK(zab_instantiate(&registry, id, &desc, &instance));
    float position[3], rotation[4], scale[3];
    ZAB_CHECK(zscene_node_get_local_trs(&scene, zab_instance_node(&instance, 2),
                                        position, rotation, scale));
    float norm = sqrtf(0.59375f * 0.59375f + 0.4375f * 0.4375f);
    ZAB_CHECK(zab_near(rotation[0], 0.59375f / norm) &&
              zab_near(rotation[3], 0.4375f / norm) &&
              zab_near(rotation[1], 0) && zab_near(rotation[2], 0));
    zab_mix_instance(&instance, hash);
    ZAB_CHECK(zab_instance_destroy(&instance));
    return true;
}

static bool zab_check_rollback_and_cleanup(struct zscene *scene, zab_registry *registry,
                                           zab_asset_id id, const zab_template *shared,
                                           zscene_node_t parent, zab_instance *second,
                                           zsk_vec3 positions[3], uint64_t *digest)
{
    const float identity[4] = {0, 0, 0, 1}, unit[3] = {1, 1, 1};
    const float parent_position[3] = {1, 0, 0}, double_scale[3] = {2, 2, 2};
    float local_position[3], local_rotation[4], local_scale[3];
    float restored_position[3], restored_rotation[4], restored_scale[3];
    zsk_vec3 before[3];
    ZAB_CHECK(zscene_node_get_local_trs(scene, zab_instance_node(second, 2),
                                        local_position, local_rotation, local_scale));
    memcpy(before, positions, sizeof before);
    ZAB_CHECK(zscene_node_set_local_trs(scene, parent, parent_position, identity, double_scale));
    ZAB_CHECK(zscene_update_world_transforms(scene));
    ZAB_CHECK(!zab_instance_set_clip(second, 0, 0.25f));
    ZAB_CHECK(zscene_node_get_local_trs(scene, zab_instance_node(second, 2),
                                        restored_position, restored_rotation, restored_scale));
    ZAB_CHECK(!memcmp(local_position, restored_position, sizeof local_position));
    ZAB_CHECK(!memcmp(local_rotation, restored_rotation, sizeof local_rotation));
    ZAB_CHECK(!memcmp(local_scale, restored_scale, sizeof local_scale));
    ZAB_CHECK(!memcmp(before, positions, sizeof before));
    union zscene_prop_value property;
    ZAB_CHECK(zscene_prop_get(scene, second->root, "zab.time", ZSCENE_PROP_F32, &property));
    ZAB_CHECK(zab_near(property.f32, 0.75f));
    ZAB_CHECK(zscene_node_set_local_trs(scene, parent, parent_position, identity, unit));
    ZAB_CHECK(zab_instance_evaluate(second, 0.75f));
    ZAB_CHECK(zab_instance_destroy(second));
    ZAB_CHECK(zab_registry_refcount(registry, id) == 0);
    ZAB_CHECK(zab_registry_get(registry, id) == shared && zscene_node_count(scene) == 1);
    ZAB_CHECK(zscene_node_destroy(scene, parent) && zscene_node_count(scene) == 0);
    ZAB_CHECK(!zab_instance_destroy(second));
    ZAB_CHECK(zab_mix_ktx2(digest));
    ZAB_CHECK(zab_step_case(digest));
    ZAB_CHECK(zab_cubic_case(digest));
    return true;
}

static bool zab_check_shared_instances(struct zscene *scene, zab_registry *registry,
                                       zab_asset_id id, const zab_template *shared,
                                       zscene_node_t parent, zab_instance *first,
                                       zab_instance *second, zsk_vec3 positions[2][3],
                                       zsk_vec3 normals[2][3], uint64_t *digest)
{
    zab_instance_desc desc = zab_desc(scene, positions[0], normals[0]);
    desc.translation[0] = 10;
    ZAB_CHECK(zab_instantiate(registry, id, &desc, first));
    ZAB_CHECK(zab_registry_refcount(registry, id) == 1);
    zab_mix_instance(first, digest);
    desc.parent = parent;
    desc.translation[0] = -4;
    desc.translation[1] = 2;
    desc.translation[2] = 1;
    desc.time = 0.5f;
    desc.sample_mode = ZANIM_SAMPLE_LOOP;
    desc.positions = positions[1];
    desc.normals = normals[1];
    ZAB_CHECK(zab_instantiate(registry, id, &desc, second));
    ZAB_CHECK(zab_registry_refcount(registry, id) == 2);
    zab_mix_instance(second, digest);
    ZAB_CHECK(zscene_node_parent(scene, second->root) == parent);
    ZAB_CHECK(zab_instance_asset(first) == shared && zab_instance_asset(second) == shared);
    ZAB_CHECK(zab_instance_asset(first)->storage.positions ==
              zab_instance_asset(second)->storage.positions);
    ZAB_CHECK(zab_instance_asset(first)->storage.textures[0].view.data ==
              zab_instance_asset(second)->storage.textures[0].view.data);
    ZAB_CHECK(first->positions != second->positions && first->live && second->live);

    zab_instance rejected;
    zab_instance_desc small = desc;
    small.vertex_capacity = 2;
    ZAB_CHECK(!zab_instantiate(registry, id, &small, &rejected));
    ZAB_CHECK(!rejected.live && zscene_node_count(scene) == 13);
    float pose_a[3], pose_b[3], rotation_a[4], rotation_b[4], scale[3];
    ZAB_CHECK(zscene_node_get_world_trs(scene, zab_instance_node(first, 2),
                                        pose_a, rotation_a, scale));
    ZAB_CHECK(zscene_node_get_world_trs(scene, zab_instance_node(second, 2),
                                        pose_b, rotation_b, scale));
    ZAB_CHECK(memcmp(rotation_a, rotation_b, sizeof rotation_a) != 0);
    ZAB_CHECK(memcmp(positions[0], positions[1], sizeof positions[0]) != 0);
    ZAB_CHECK(zab_near(positions[0][0].x, 10) && zab_near(positions[0][0].y, 1));
    ZAB_CHECK(zab_near(positions[1][1].x, -2.29289322f) &&
              zab_near(positions[1][1].y, 3.70710678f));
    ZAB_CHECK(zab_near(normals[0][0].z, 1) && zab_near(normals[1][0].z, 1));
    ZAB_CHECK(zscene_node_count(scene) == 13);
    return true;
}

static bool zab_acceptance(uint64_t *digest_out)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    zab_fixture fixture;
    zab_fixture_make(&fixture);
    zab_registry registry;
    ZAB_CHECK(zab_registry_init(&registry, zab_scenario_templates, 1));
    ZAB_CHECK(zab_import_scratch_init(&zab_scenario_scratch, zab_scenario_png_scratch,
                                      sizeof zab_scenario_png_scratch));
    zab_asset_id id;
    ZAB_CHECK(zab_import_glb(&registry, fixture.bytes, fixture.length,
                             &zab_scenario_scratch, &id));
    zab_asset_id expected_id = zab_content_digest(fixture.bytes, fixture.length);
    ZAB_CHECK(!memcmp(id.bytes, expected_id.bytes, sizeof id.bytes));
    ZAB_CHECK(registry.count == 1 && zab_registry_refcount(&registry, id) == 0);
    const zab_template *shared = zab_registry_get(&registry, id);
    ZAB_CHECK(shared && shared->vertex_count == 3 && shared->index_count == 3);
    ZAB_CHECK(shared->joint_count == 3 && shared->clip_count == 1);
    ZAB_CHECK(shared->material_count == 1 && shared->texture_count == 1);
    ZAB_CHECK(shared->storage.textures[0].kind == ZAB_TEXTURE_RGBA8);
    ZAB_CHECK(shared->storage.textures[0].width == 1 &&
              shared->storage.textures[0].height == 1 && shared->texture_byte_used == 4);
    ZAB_CHECK(zab_near(shared->storage.materials[0].pbr.metallic, 0.2f));
    zab_mix_material(shared, &digest);

    struct zscene scene;
    ZAB_CHECK(zscene_bytes_needed(32, 128, 0) <= sizeof zab_scenario_scene_memory);
    ZAB_CHECK(zscene_init(&scene, zab_scenario_scene_memory,
                          sizeof zab_scenario_scene_memory, 32, 128, 0));
    const float identity[4] = {0, 0, 0, 1}, unit[3] = {1, 1, 1};
    const float parent_position[3] = {1, 0, 0};
    zscene_node_t parent = zscene_node_create(&scene, "parent", ZSCENE_NODE_NULL);
    ZAB_CHECK(parent && zscene_node_set_local_trs(&scene, parent, parent_position,
                                                  identity, unit));
    zsk_vec3 positions[2][3], normals[2][3];
    zab_instance first, second;
    ZAB_CHECK(zab_check_shared_instances(&scene, &registry, id, shared, parent,
                                         &first, &second, positions, normals, &digest));

    ZAB_CHECK(zab_instance_set_clip(&second, ZAB_NO_INDEX, 0.5f));
    float local_position[3], local_rotation[4], local_scale[3];
    ZAB_CHECK(zscene_node_get_local_trs(&scene, zab_instance_node(&second, 2),
                                        local_position, local_rotation, local_scale));
    ZAB_CHECK(zab_near(local_rotation[3], 1));
    ZAB_CHECK(zab_instance_set_clip(&second, 0, 0.5f));
    zsk_vec3 wrapped[3];
    memcpy(wrapped, positions[1], sizeof wrapped);
    ZAB_CHECK(zab_instance_evaluate(&second, 2.5f));
    ZAB_CHECK(!memcmp(wrapped, positions[1], sizeof wrapped));
    ZAB_CHECK(zab_instance_destroy(&first));
    ZAB_CHECK(zab_registry_refcount(&registry, id) == 1);
    ZAB_CHECK(!zab_instance_asset(&first) && zab_instance_asset(&second) == shared);
    ZAB_CHECK(zscene_node_count(&scene) == 7);
    ZAB_CHECK(zscene_update_world_transforms(&scene));
    zsk_vec3 before[3];
    memcpy(before, positions[1], sizeof before);
    ZAB_CHECK(zab_instance_evaluate(&second, 0.75f));
    ZAB_CHECK(memcmp(before, positions[1], sizeof before) != 0);
    zab_mix_instance(&second, &digest);

    ZAB_CHECK(zab_check_rollback_and_cleanup(&scene, &registry, id, shared, parent,
                                             &second, positions[1], &digest));
    *digest_out = digest;
    return true;
}

#endif
