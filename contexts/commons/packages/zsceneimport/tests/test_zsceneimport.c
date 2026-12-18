/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scene_fixture.h"

static void test_restat(struct scene_fixture *scene)
{
    scene_edit_wall(scene, wall_equivalent);
    scene_plan(scene, 3);
    zsi_build_stats stats = scene_finish(scene, 1, 3);
    scene_expect_stats(&stats, 1, 2);
    for (uint32_t id = WALL_ALBEDO; id <= WORLD_CELL; ++id)
        assert(scene->calls[id] == (id == WALL_ALBEDO ? 1u : 0u));
    scene_expect_live(scene, 1, 2);

    scene_edit_wall(scene, wall_equivalent);
    scene_plan(scene, 0);
    zsi_build_stats same = scene_finish(scene, 1, 3);
    scene_expect_stats(&same, 0, 0);
    assert(scene_hash_equal(&stats.manifest_digest, &same.manifest_digest));
}

static void test_failed_cook(struct scene_fixture *scene)
{
    scene_edit_wall(scene, wall_original);
    scene->fail_id = WALL_MATERIAL;
    scene_plan(scene, 3);

    zsi_build_stats stats;
    assert(zsi_step_background(&scene->pipeline, 1, 3, 3, &stats) == ZSI_MORE);
    assert(scene->calls[WALL_ALBEDO] == 1);
    scene_expect_live(scene, 1, 2);
    assert(zsi_step_background(&scene->pipeline, 1, 3, 3, &stats) == ZSI_ERR_COOK);
    assert(scene->calls[WALL_MATERIAL] == 1);
    assert(scene->calls[WORLD_CELL] == 0);
    scene_expect_live(scene, 1, 2);
    scene->fail_id = 0;
}

static void test_rejected_publish(struct scene_fixture *scene)
{
    scene->reject_id = WORLD_CELL;
    scene_plan(scene, 3);

    zsi_build_stats stats;
    assert(zsi_step_background(&scene->pipeline, 3, 3, 3, &stats) == ZSI_ERR_PUBLISH);
    scene_expect_live(scene, 1, 2);
    scene->reject_id = 0;
    assert(zsi_step_background(&scene->pipeline, 0, 4, 4, &stats) == ZSI_OK);
    scene_expect_stats(&stats, 3, 0);
    for (uint32_t id = WALL_ALBEDO; id <= WORLD_CELL; ++id)
        assert(scene->calls[id] == (scene_wall_product(id) ? 1u : 0u));
    scene_expect_live(scene, 1, 4);
}

static void test_process_edit(struct scene_fixture *scene)
{
    assert(zsi_set_input(&scene->pipeline, COOK_SETTINGS, cook_settings_changed,
                         sizeof cook_settings_changed - 1) == ZSI_OK);
    scene_plan(scene, 2);
    zsi_build_stats stats = scene_finish(scene, 1, 5);
    scene_expect_stats(&stats, 2, 0);
    for (uint32_t id = WALL_ALBEDO; id <= WORLD_CELL; ++id) {
        unsigned expected = id == INTERIOR_LIGHTMAP || id == WORLD_CELL ? 1u : 0u;
        assert(scene->calls[id] == expected);
    }
}

static void test_priority(void)
{
    static struct scene_fixture scene;
    assert(zsi_init(&scene.pipeline, scene_cook, &scene, NULL, NULL) == ZSI_OK);
    assert(zsi_add_product(&scene.pipeline, ROOF_ALBEDO, ZAP_KIND_TEXTURE, 1) == ZSI_OK);
    assert(zsi_add_product(&scene.pipeline, FLOOR_ALBEDO, ZAP_KIND_TEXTURE, 2) == ZSI_OK);
    scene_plan(&scene, 2);
    assert(zsi_step_background(&scene.pipeline, 1, 1, 1, NULL) == ZSI_MORE);
    assert(scene.calls[FLOOR_ALBEDO] == 1 && scene.calls[ROOF_ALBEDO] == 0);
    assert(zsi_step_background(&scene.pipeline, 1, 1, 1, NULL) == ZSI_OK);
    assert(scene.calls[FLOOR_ALBEDO] == 1 && scene.calls[ROOF_ALBEDO] == 1);
}

static void test_cancel_build(struct scene_fixture *scene)
{
    struct zcook_cooked before, after;
    uint64_t live = zhotload_table_digest(&scene->live);
    assert(zsi_get_product(&scene->pipeline, WALL_ALBEDO, &before) == ZSI_OK);
    scene_edit_wall(scene, wall_changed);
    scene_plan(scene, 3);
    assert(zsi_step_background(&scene->pipeline, 1, 6, 6, NULL) == ZSI_MORE);
    assert(scene->calls[WALL_ALBEDO] == 1 && scene->calls[WALL_MATERIAL] == 0);

    scene_edit_wall(scene, wall_original);
    assert(zsi_step_background(&scene->pipeline, 3, 6, 6, NULL) == ZSI_ERR_STATE);
    scene_plan(scene, 0);
    zsi_build_stats stats = scene_finish(scene, 1, 6);
    scene_expect_stats(&stats, 0, 0);
    assert(zhotload_table_digest(&scene->live) == live);
    assert(zsi_get_product(&scene->pipeline, WALL_ALBEDO, &after) == ZSI_OK);
    assert(scene_hash_equal(&before.hash, &after.hash) && before.disk_bytes == after.disk_bytes);
}

static void test_api_errors(void)
{
    static zsi_pipeline pipeline;
    struct zcook_cooked cooked;
    assert(zsi_init(&pipeline, NULL, NULL, NULL, NULL) == ZSI_ERR_ARG);
    assert(zsi_init(&pipeline, scene_cook, NULL, NULL, NULL) == ZSI_OK);
    assert(zsi_step_background(&pipeline, 1, 1, 1, NULL) == ZSI_ERR_STATE);
    assert(zsi_add_input(&pipeline, WALL_SOURCE, ZSI_DEP_RUNTIME, "", 0) == ZSI_ERR_ARG);
    assert(zsi_add_input(&pipeline, WALL_SOURCE, ZSI_DEP_SOURCE,
                         wall_original, sizeof wall_original - 1) == ZSI_OK);
    assert(zsi_add_product(&pipeline, WALL_ALBEDO, ZAP_KIND_TEXTURE, 1) == ZSI_OK);
    assert(zsi_set_input(&pipeline, WALL_ALBEDO, "", 0) == ZSI_ERR_ARG);
    assert(zsi_set_input(&pipeline, ROOF_SOURCE, "", 0) == ZSI_ERR_NOT_FOUND);
    assert(zsi_get_product(&pipeline, WALL_ALBEDO, &cooked) == ZSI_ERR_NOT_FOUND);
    assert(zsi_add_dependency(&pipeline, WALL_ALBEDO,
                              ZSI_DEP_SOURCE, ROOF_SOURCE) == ZSI_ERR_NOT_FOUND);
    assert(zsi_add_dependency(&pipeline, WALL_ALBEDO,
                              ZSI_DEP_PROCESS, WALL_SOURCE) == ZSI_ERR_ARG);
    assert(zsi_recompute_dirty(&pipeline, NULL) == ZSI_OK);
    assert(zsi_recompute_dirty(&pipeline, NULL) == ZSI_ERR_STATE);
    assert(zsi_add_dependency(&pipeline, WALL_ALBEDO,
                              ZSI_DEP_SOURCE, WALL_SOURCE) == ZSI_ERR_STATE);
}

static bool compatibility_cook(const zsi_job *job, void *context,
                               const void **bytes, size_t *size)
{
    zsi_job fixed = *job;
    if (fixed.id == WALL_MATERIAL)
        fixed.recipe = (struct zcook_hash){.b = {WALL_MATERIAL}};
    return scene_cook(&fixed, context, bytes, size);
}

static bool compatibility_validate(const zhotload_candidate *candidate, void *context)
{
    if (candidate->asset_id == FLOOR_ALBEDO) {
        assert(candidate->dependency_count == 1);
        assert(candidate->dependencies[0].asset_id == WALL_MATERIAL);
        assert(candidate->dependencies[0].revision_id == candidate->revision_id);
    }
    if (candidate->asset_id == WALL_MATERIAL && candidate->revision_id > 1) {
        assert(candidate->dependency_count == 2);
        assert(candidate->dependencies[1].asset_id == ROOF_ALBEDO);
        assert(candidate->dependencies[1].revision_id == 1);
    }
    return scene_validate(candidate, context);
}

static void compatibility_init(struct scene_fixture *scene)
{
    assert(zcook_hash_bytes(wall_changed, sizeof wall_changed - 1,
                            &scene->wall_changed_hash) == ZCOOK_OK);
    assert(zhotload_init(&scene->live, scene->slots, PRODUCT_COUNT,
                         scene->revisions, 3 * PRODUCT_COUNT,
                         scene->staged, PRODUCT_COUNT,
                         scene->dependencies, 2 * PRODUCT_COUNT) == ZHOTLOAD_OK);
    assert(zsi_init(&scene->pipeline, compatibility_cook, scene, &scene->live,
                    compatibility_validate) == ZSI_OK);
    assert(zsi_add_input(&scene->pipeline, WALL_SOURCE, ZSI_DEP_SOURCE,
                         wall_original, sizeof wall_original - 1) == ZSI_OK);
    assert(zsi_add_product(&scene->pipeline, WALL_ALBEDO, ZAP_KIND_TEXTURE, 1) == ZSI_OK);
    assert(zsi_add_product(&scene->pipeline, ROOF_ALBEDO, ZAP_KIND_TEXTURE, 1) == ZSI_OK);
    assert(zsi_add_product(&scene->pipeline, FLOOR_ALBEDO, ZAP_KIND_TEXTURE, 1) == ZSI_OK);
    assert(zsi_add_product(&scene->pipeline, WALL_MATERIAL, ZAP_KIND_MATERIAL, 1) == ZSI_OK);
    assert(zsi_add_product(&scene->pipeline, WORLD_CELL, ZAP_KIND_DATA, 1) == ZSI_OK);
    assert(zsi_add_dependency(&scene->pipeline, WALL_ALBEDO,
                              ZSI_DEP_SOURCE, WALL_SOURCE) == ZSI_OK);
    assert(zsi_add_dependency(&scene->pipeline, WALL_MATERIAL,
                              ZSI_DEP_RUNTIME, WALL_ALBEDO) == ZSI_OK);
    assert(zsi_add_dependency(&scene->pipeline, FLOOR_ALBEDO,
                              ZSI_DEP_RUNTIME, WALL_MATERIAL) == ZSI_OK);
    assert(zsi_add_dependency(&scene->pipeline, WORLD_CELL,
                              ZSI_DEP_RUNTIME, FLOOR_ALBEDO) == ZSI_OK);
    scene_plan(scene, 5);
    assert(scene_finish(scene, 1, 1).rebuilt == 5);
}

static void compatibility_retry(struct scene_fixture *scene, uint64_t frame,
                                uint32_t rebuilt, uint32_t reject_id)
{
    uint64_t before = zhotload_table_digest(&scene->live);
    const uint32_t rebound[] = {WALL_MATERIAL, FLOOR_ALBEDO, WORLD_CELL};
    zhotload_view old[sizeof rebound / sizeof *rebound];
    for (size_t i = 0; i < sizeof rebound / sizeof *rebound; ++i)
        assert(zhotload_lookup(&scene->live, rebound[i], &old[i]) == ZHOTLOAD_OK);
    scene->reject_id = reject_id;
    zsi_build_stats stats;
    assert(zsi_step_background(&scene->pipeline, rebuilt, frame, frame,
                               &stats) == ZSI_ERR_PUBLISH);
    assert(zhotload_table_digest(&scene->live) == before);
    scene->reject_id = 0;
    assert(zsi_step_background(&scene->pipeline, 0, frame, frame, &stats) == ZSI_OK);
    assert(stats.rebuilt == rebuilt && stats.skipped == 5 - rebuilt);
    assert(stats.restat_pruned == 2);
    assert(scene->calls[WALL_ALBEDO] == (rebuilt == 2 ? 1u : 0u));
    assert(scene->calls[WALL_MATERIAL] == 1 && scene->calls[ROOF_ALBEDO] == 0);
    for (size_t i = 0; i < sizeof rebound / sizeof *rebound; ++i) {
        zhotload_view current;
        assert(zhotload_lookup(&scene->live, rebound[i], &current) == ZHOTLOAD_OK);
        assert(current.revision_id == frame);
        assert(memcmp(old[i].content_digest, current.content_digest,
                      sizeof current.content_digest) == 0);
    }
}

static void test_compatibility(void)
{
    static struct scene_fixture scene;
    compatibility_init(&scene);

    assert(zsi_add_dependency(&scene.pipeline, WALL_MATERIAL,
                              ZSI_DEP_RUNTIME, ROOF_ALBEDO) == ZSI_OK);
    scene_plan(&scene, 3);
    compatibility_retry(&scene, 2, 1, WORLD_CELL);

    scene_edit_wall(&scene, wall_changed);
    scene_plan(&scene, 4);
    compatibility_retry(&scene, 3, 2, WALL_MATERIAL);
}

int main(void)
{
    static struct scene_fixture incremental, fresh;
    struct zcook_hash digest = scene_demo(&incremental, &fresh);
    test_restat(&incremental);
    test_failed_cook(&incremental);
    test_rejected_publish(&incremental);
    test_process_edit(&incremental);
    test_cancel_build(&incremental);
    test_priority();
    test_api_errors();
    test_compatibility();
    scene_print_digest(&digest);
    return 0;
}
