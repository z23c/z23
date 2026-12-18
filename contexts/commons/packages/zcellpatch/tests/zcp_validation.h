/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCP_VALIDATION_H
#define ZCP_VALIDATION_H

#include <math.h>

static void zcp_test_prepare(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    memset(f, 0, sizeof *f);
    assert(!zcp_scenario_base());
    assert(!zcp_scenario_graph());
    assert(!zcp_scenario_runtime_open(&f->current, &f->base, 1));
}

static void zcp_test_reject(zcp_mutation *mutation, zcp_status expected)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    uint64_t before = zcp_overlay_digest(&f->current.overlay);
    bool dirty = f->current.overlay.dirty;
    assert(zcp_edit(&f->current.overlay, mutation, 500, &f->effects) == expected);
    assert(zcp_overlay_digest(&f->current.overlay) == before);
    assert(f->current.overlay.dirty == dirty);
    assert(!memcmp(f->base_bytes, f->original_bytes, sizeof f->base_bytes));
}

static void zcp_test_transforms(void)
{
    zcp_transform transform = zcp_identity_transform();
    assert(zcp_transform_valid(&transform));
    assert(!zcp_transform_valid(NULL));
    transform.position[0] = NAN;
    assert(!zcp_transform_valid(&transform));
    zcp_test_prepare();
    zcp_mutation edit = {.operation = ZCP_MOVE, .entity_id = 200,
                         .transform = transform};
    zcp_test_reject(&edit, ZCP_ERR_ARG);
    edit.transform = zcp_identity_transform();
    edit.transform.position[2] = INFINITY;
    zcp_test_reject(&edit, ZCP_ERR_ARG);
    edit.transform.position[2] = 0;
    edit.transform.scale[1] = 0;
    zcp_test_reject(&edit, ZCP_ERR_ARG);
    edit.entity_id = 0;
    zcp_test_reject(&edit, ZCP_ERR_ARG);
    edit.entity_id = UINT64_MAX;
    zcp_test_reject(&edit, ZCP_ERR_ARG);
}

static void zcp_test_init_guards(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    zcp_overlay output = {0};
    assert(zcp_overlay_init(NULL, f->current.patches, 16, &f->current.cells,
                            &f->base, 1, 0) == ZCP_ERR_ARG);
    assert(zcp_overlay_init(&output, NULL, 16, &f->current.cells,
                            &f->base, 1, 0) == ZCP_ERR_ARG);
    assert(zcp_overlay_init(&output, f->current.patches, 0, &f->current.cells,
                            &f->base, 1, 0) == ZCP_ERR_ARG);
    assert(zcp_overlay_init(&output, f->current.patches, 16, &f->current.cells,
                            &f->base, 0, 0) == ZCP_ERR_ARG);
    zcp_base_cell bad = f->base;
    bad.coord.x = INT64_MAX;
    assert(zcp_overlay_init(&output, f->current.patches, 16, &f->current.cells,
                            &bad, 1, 0) == ZCP_ERR_ARG);
    bad = f->base;
    bad.base_hash[0] ^= 1;
    assert(zcp_overlay_init(&output, f->current.patches, 16, &f->current.cells,
                            &bad, 1, 0) == ZCP_ERR_STALE_BASE);
    assert(!zcp_overlay_encode(NULL, f->wire, sizeof f->wire));
    assert(zcp_overlay_digest(NULL) == 0);
    assert(zcp_compact(&f->current.overlay, (zcrdt_hlc){0},
                       f->scratch_a, 16) == ZCP_ERR_ARG);
}

static void zcp_test_entity_guards(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    zcp_mutation edit = {.operation = ZCP_MOVE, .entity_id = 999,
                         .transform = zcp_identity_transform()};
    zcp_test_reject(&edit, ZCP_ERR_ENTITY);
    edit = (zcp_mutation){.operation = ZCP_SPAWN, .entity_id = 100,
                          .subject_id = 50, .transform = zcp_identity_transform()};
    edit.asset_hash[0] = 1;
    zcp_test_reject(&edit, ZCP_ERR_EXISTS);
    edit = (zcp_mutation){.operation = ZCP_SPAWN, .entity_id = 500,
                          .subject_id = 50, .transform = zcp_identity_transform()};
    zcp_test_reject(&edit, ZCP_ERR_ARG);
    zcp_entity entity;
    bool present = true;
    assert(zcp_resolve(&f->current.overlay, 999, &entity, &present) == ZCP_ERR_ENTITY);
    assert(!present);
    assert(zcp_resolve(&f->current.overlay, 100, NULL, &present) == ZCP_ERR_ARG);
    assert(zcp_edit(&f->current.overlay, NULL, 1, NULL) == ZCP_ERR_ARG);
    assert(zcp_merge(&f->current.overlay, NULL, f->scratch_a, 16, 1, NULL) == ZCP_ERR_ARG);
}

static void zcp_test_capacity_and_effects(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    f->current.overlay.capacity = 4;
    assert(!zcp_scenario_edits());
    assert(f->current.overlay.count == 4);
    zcp_mutation edit = {.operation = ZCP_SPAWN, .entity_id = 501,
        .subject_id = 50, .transform = zcp_identity_transform()};
    edit.asset_hash[0] = 1;
    zcp_test_reject(&edit, ZCP_ERR_FULL);
    size_t count = 99;
    assert(zcp_compose(&f->current.overlay, f->composed, 1, &count) == ZCP_ERR_FULL);
    assert(count == 0);
    zcp_test_prepare();
    f->effects.recook_capacity = 0;
    edit = (zcp_mutation){.operation = ZCP_STRUCTURE, .entity_id = 100, .structure = 8};
    zcp_test_reject(&edit, ZCP_ERR_FULL);
    assert(f->effects.recook_count == 0 && f->effects.light_count == 0);
    assert(!f->current.overlay.dirty && !f->current.records[0].dirty);
}

static void zcp_test_validation(void)
{
    zcp_test_prepare();
    zcp_test_init_guards();
    zcp_test_transforms();
    zcp_test_entity_guards();
    zcp_test_capacity_and_effects();
}

#endif
