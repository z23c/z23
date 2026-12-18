/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSCENEIMPORT_SCENE_FIXTURE_H
#define ZSCENEIMPORT_SCENE_FIXTURE_H

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "zsceneimport/zsceneimport.h"

enum scene_id {
    WALL_ALBEDO = 1, ROOF_ALBEDO, FLOOR_ALBEDO, SKY_ENV,
    WALL_MATERIAL, ROOF_MATERIAL, FLOOR_MATERIAL,
    SHELL_MESH, FLOOR_MESH, INTERIOR_LIGHTMAP, WORLD_CELL,
    PRODUCT_COUNT = WORLD_CELL,
    WALL_SOURCE = 20, ROOF_SOURCE, FLOOR_SOURCE, SKY_SOURCE,
    SHELL_SOURCE, PLANE_SOURCE, LIGHT_SOURCE, CELL_SOURCE, COOK_SETTINGS
};

static const char wall_original[] = "wall_albedo: limestone";
static const char wall_changed[] = "wall_albedo: sandstone";
static const char wall_equivalent[] = "wall_albedo: sandstone\n";
static const char cook_settings_original[] = "target: preview";
static const char cook_settings_changed[] = "target: final";

struct scene_payload {
    struct zcook_hash digest;
    struct zcook_hash bytes;
};

struct scene_fixture {
    zsi_pipeline pipeline;
    zhotload live;
    zhotload_slot slots[PRODUCT_COUNT];
    zhotload_revision revisions[3 * PRODUCT_COUNT];
    zhotload_candidate staged[PRODUCT_COUNT];
    zhotload_dependency dependencies[2 * PRODUCT_COUNT];
    struct zcook_hash wall_changed_hash;
    struct zcook_hash wall_equivalent_hash;
    struct scene_payload payloads[2 * PRODUCT_COUNT];
    size_t payload_count;
    unsigned calls[PRODUCT_COUNT + 1];
    uint32_t fail_id;
    uint32_t reject_id;
};

struct scene_input {
    uint32_t id;
    const char *bytes;
};

static const struct scene_input scene_inputs[] = {
    {WALL_SOURCE, wall_original}, {ROOF_SOURCE, "roof_albedo: slate"},
    {FLOOR_SOURCE, "floor_albedo: oak"}, {SKY_SOURCE, "sky_env: dusk"},
    {SHELL_SOURCE, "mesh: house shell"}, {PLANE_SOURCE, "mesh: floor plane"},
    {LIGHT_SOURCE, "lightmap: baked interior"}, {CELL_SOURCE, "cell: cottage"},
    {COOK_SETTINGS, cook_settings_original},
};

static const enum zap_kind scene_products[] = {
    ZAP_KIND_TEXTURE, ZAP_KIND_TEXTURE, ZAP_KIND_TEXTURE, ZAP_KIND_TEXTURE,
    ZAP_KIND_MATERIAL, ZAP_KIND_MATERIAL, ZAP_KIND_MATERIAL,
    ZAP_KIND_MESH, ZAP_KIND_MESH, ZAP_KIND_TEXTURE, ZAP_KIND_DATA,
};

struct scene_edge {
    uint32_t product;
    zsi_dep tier;
    uint32_t dependency;
};

static const struct scene_edge scene_edges[] = {
    {WALL_ALBEDO, ZSI_DEP_SOURCE, WALL_SOURCE},
    {ROOF_ALBEDO, ZSI_DEP_SOURCE, ROOF_SOURCE},
    {FLOOR_ALBEDO, ZSI_DEP_SOURCE, FLOOR_SOURCE},
    {SKY_ENV, ZSI_DEP_SOURCE, SKY_SOURCE},
    {SHELL_MESH, ZSI_DEP_SOURCE, SHELL_SOURCE},
    {FLOOR_MESH, ZSI_DEP_SOURCE, PLANE_SOURCE},
    {INTERIOR_LIGHTMAP, ZSI_DEP_SOURCE, LIGHT_SOURCE},
    {WORLD_CELL, ZSI_DEP_SOURCE, CELL_SOURCE},
    {INTERIOR_LIGHTMAP, ZSI_DEP_PROCESS, COOK_SETTINGS},
    {WALL_MATERIAL, ZSI_DEP_RUNTIME, WALL_ALBEDO},
    {ROOF_MATERIAL, ZSI_DEP_RUNTIME, ROOF_ALBEDO},
    {FLOOR_MATERIAL, ZSI_DEP_RUNTIME, FLOOR_ALBEDO},
    {WORLD_CELL, ZSI_DEP_RUNTIME, WALL_MATERIAL},
    {WORLD_CELL, ZSI_DEP_RUNTIME, ROOF_MATERIAL},
    {WORLD_CELL, ZSI_DEP_RUNTIME, FLOOR_MATERIAL},
    {WORLD_CELL, ZSI_DEP_RUNTIME, SHELL_MESH},
    {WORLD_CELL, ZSI_DEP_RUNTIME, FLOOR_MESH},
    {WORLD_CELL, ZSI_DEP_RUNTIME, INTERIOR_LIGHTMAP},
    {WORLD_CELL, ZSI_DEP_RUNTIME, SKY_ENV},
};

static bool scene_hash_equal(const struct zcook_hash *a, const struct zcook_hash *b)
{
    return memcmp(a->b, b->b, sizeof a->b) == 0;
}

static struct zcook_hash scene_wall_output(const zsi_job *job,
                                           const struct scene_fixture *scene)
{
    for (uint32_t i = 0; i < job->dependency_count; ++i) {
        const zsi_dependency *dep = &job->dependencies[i];
        if (dep->id == WALL_SOURCE && dep->tier == ZSI_DEP_SOURCE) {
            /* The importer drops a trailing newline in this texture source. */
            if (scene_hash_equal(&dep->digest, &scene->wall_equivalent_hash))
                return scene->wall_changed_hash;
            return dep->digest;
        }
    }
    assert(false);
    return (struct zcook_hash){0};
}

static const struct scene_payload *scene_find_payload(const struct scene_fixture *scene,
                                                       const uint8_t *digest)
{
    for (size_t i = 0; i < scene->payload_count; ++i)
        if (memcmp(scene->payloads[i].digest.b, digest, ZCOOK_HASH_BYTES) == 0)
            return &scene->payloads[i];
    return NULL;
}

static bool scene_cook(const zsi_job *job, void *context,
                       const void **bytes, size_t *size)
{
    struct scene_fixture *scene = context;
    assert(job->id >= WALL_ALBEDO && job->id <= WORLD_CELL);
    assert(job->kind == scene_products[job->id - 1]);
    ++scene->calls[job->id];
    if (job->id == scene->fail_id) return false;
    struct scene_payload output = {
        .bytes = job->id == WALL_ALBEDO ? scene_wall_output(job, scene) : job->recipe,
    };
    assert(zcook_hash_bytes(output.bytes.b, sizeof output.bytes.b, &output.digest) == ZCOOK_OK);
    const struct scene_payload *stored = scene_find_payload(scene, output.digest.b);
    if (!stored) {
        assert(scene->payload_count < sizeof scene->payloads / sizeof *scene->payloads);
        scene->payloads[scene->payload_count] = output;
        stored = &scene->payloads[scene->payload_count++];
    }
    *bytes = stored->bytes.b;
    *size = sizeof stored->bytes.b;
    return true;
}

static bool scene_validate(const zhotload_candidate *candidate, void *context)
{
    const struct scene_fixture *scene = context;
    return candidate->asset_id != scene->reject_id &&
        candidate->byte_size == ZCOOK_HASH_BYTES &&
        scene_find_payload(scene, candidate->content_digest) != NULL;
}

static void scene_add_inputs(struct scene_fixture *scene, bool reverse, bool changed)
{
    const size_t count = sizeof scene_inputs / sizeof *scene_inputs;
    for (size_t i = 0; i < count; ++i) {
        const struct scene_input *input = &scene_inputs[reverse ? count - 1 - i : i];
        const char *bytes = changed && input->id == WALL_SOURCE
            ? wall_changed : input->bytes;
        zsi_dep tier = input->id == COOK_SETTINGS ? ZSI_DEP_PROCESS : ZSI_DEP_SOURCE;
        assert(zsi_add_input(&scene->pipeline, input->id, tier, bytes,
                             strlen(bytes)) == ZSI_OK);
    }
}

static void scene_init(struct scene_fixture *scene, bool reverse, bool changed)
{
    assert(zcook_hash_bytes(wall_changed, sizeof wall_changed - 1,
                            &scene->wall_changed_hash) == ZCOOK_OK);
    assert(zcook_hash_bytes(wall_equivalent, sizeof wall_equivalent - 1,
                            &scene->wall_equivalent_hash) == ZCOOK_OK);
    assert(zhotload_init(&scene->live, scene->slots, PRODUCT_COUNT,
                         scene->revisions, 3 * PRODUCT_COUNT,
                         scene->staged, PRODUCT_COUNT,
                         scene->dependencies, 2 * PRODUCT_COUNT) == ZHOTLOAD_OK);
    assert(zsi_init(&scene->pipeline, scene_cook, scene, &scene->live,
                    scene_validate) == ZSI_OK);
    scene_add_inputs(scene, reverse, changed);
    for (uint32_t i = 0; i < PRODUCT_COUNT; ++i) {
        uint32_t id = reverse ? PRODUCT_COUNT - i : i + 1;
        assert(zsi_add_product(&scene->pipeline, id, scene_products[id - 1],
                               PRODUCT_COUNT - id) == ZSI_OK);
    }
    const size_t count = sizeof scene_edges / sizeof *scene_edges;
    for (size_t i = 0; i < count; ++i) {
        const struct scene_edge *edge = &scene_edges[reverse ? count - 1 - i : i];
        assert(zsi_add_dependency(&scene->pipeline, edge->product,
                                  edge->tier, edge->dependency) == ZSI_OK);
    }
}

static void scene_edit_wall(struct scene_fixture *scene, const char *bytes)
{
    assert(zsi_set_input(&scene->pipeline, WALL_SOURCE, bytes, strlen(bytes)) == ZSI_OK);
}

static void scene_plan(struct scene_fixture *scene, uint32_t expected)
{
    uint32_t count = UINT32_MAX;
    memset(scene->calls, 0, sizeof scene->calls);
    assert(zsi_recompute_dirty(&scene->pipeline, &count) == ZSI_OK);
    assert(count == expected);
}

static zsi_build_stats scene_finish(struct scene_fixture *scene, uint32_t budget,
                                    uint64_t frame)
{
    zsi_build_stats stats;
    uint64_t before = zhotload_table_digest(&scene->live);
    for (unsigned i = 0; i <= PRODUCT_COUNT; ++i) {
        zsi_status status = zsi_step_background(&scene->pipeline, budget, frame,
                                               frame, &stats);
        if (status == ZSI_OK) return stats;
        assert(status == ZSI_MORE);
        assert(zhotload_table_digest(&scene->live) == before);
    }
    assert(false);
    return (zsi_build_stats){0};
}

static bool scene_wall_product(uint32_t id)
{
    return id == WALL_ALBEDO || id == WALL_MATERIAL || id == WORLD_CELL;
}

static void scene_expect_stats(const zsi_build_stats *stats, uint32_t rebuilt,
                               uint32_t pruned)
{
    assert(stats->total_products == PRODUCT_COUNT);
    assert(stats->rebuilt == rebuilt);
    assert(stats->skipped == PRODUCT_COUNT - rebuilt);
    assert(stats->restat_pruned == pruned);
}

static void scene_expect_live(const struct scene_fixture *scene,
                              uint64_t base_revision, uint64_t wall_revision)
{
    for (uint32_t id = WALL_ALBEDO; id <= WORLD_CELL; ++id) {
        zhotload_view view;
        struct zcook_cooked cooked;
        assert(zhotload_lookup(&scene->live, id, &view) == ZHOTLOAD_OK);
        assert(view.revision_id == (scene_wall_product(id) ? wall_revision : base_revision));
        assert(zsi_get_product(&scene->pipeline, id, &cooked) == ZSI_OK);
        assert(memcmp(view.content_digest, cooked.hash.b, sizeof cooked.hash.b) == 0);
        assert(view.byte_size == cooked.disk_bytes);
    }
}

static zsi_build_stats scene_cold(struct scene_fixture *scene, uint32_t budget)
{
    scene_plan(scene, PRODUCT_COUNT);
    zsi_build_stats stats = scene_finish(scene, budget, 1);
    scene_expect_stats(&stats, PRODUCT_COUNT, 0);
    for (uint32_t id = WALL_ALBEDO; id <= WORLD_CELL; ++id)
        assert(scene->calls[id] == 1);
    scene_expect_live(scene, 1, 1);
    return stats;
}

static zsi_build_stats scene_incremental(struct scene_fixture *scene)
{
    scene_init(scene, false, false);
    zsi_build_stats initial = scene_cold(scene, 4);
    assert(zsi_add_dependency(&scene->pipeline, WALL_ALBEDO,
                              ZSI_DEP_RUNTIME, WORLD_CELL) == ZSI_ERR_CYCLE);
    scene_edit_wall(scene, wall_changed);
    scene_plan(scene, 3);
    zsi_build_stats changed = scene_finish(scene, 1, 2);
    scene_expect_stats(&changed, 3, 0);
    assert(!scene_hash_equal(&changed.manifest_digest, &initial.manifest_digest));
    for (uint32_t id = WALL_ALBEDO; id <= WORLD_CELL; ++id)
        assert(scene->calls[id] == (scene_wall_product(id) ? 1u : 0u));
    scene_expect_live(scene, 1, 2);

    scene_edit_wall(scene, wall_changed);
    scene_plan(scene, 0);
    zsi_build_stats same = scene_finish(scene, 2, 3);
    scene_expect_stats(&same, 0, 0);
    for (uint32_t id = WALL_ALBEDO; id <= WORLD_CELL; ++id)
        assert(scene->calls[id] == 0);
    assert(scene_hash_equal(&changed.manifest_digest, &same.manifest_digest));
    scene_expect_live(scene, 1, 2);
    return changed;
}

static struct zcook_hash scene_demo(struct scene_fixture *incremental,
                                    struct scene_fixture *fresh)
{
    zsi_build_stats changed = scene_incremental(incremental);
    scene_init(fresh, true, true);
    zsi_build_stats rebuilt = scene_cold(fresh, 7);
    assert(scene_hash_equal(&changed.manifest_digest, &rebuilt.manifest_digest));
    return changed.manifest_digest;
}

static void scene_print_digest(const struct zcook_hash *digest)
{
    for (size_t i = 0; i < sizeof digest->b; ++i)
        printf("%02x", (unsigned)digest->b[i]);
    putchar('\n');
}

#endif
