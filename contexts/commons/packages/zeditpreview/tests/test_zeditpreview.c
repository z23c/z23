/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "fixture.h"

#include <float.h>

#define GOLDEN_DIGEST UINT64_C(0x1521652c675e7ac4)

static void check_zero_bytes(const void *buffer, size_t size)
{
    const unsigned char *bytes = buffer;
    for (size_t i = 0; i < size; ++i)
        assert(bytes[i] == 0);
}

static void scenario_discard(void)
{
    fixture f;
    live_snapshot before;
    setup_fixture(&f);
    take_snapshot(&f, &before);
    uint64_t live_digest = zwe_world_digest(&f.world);
    memset(f.backup.bytes, 0xa5, sizeof f.backup.bytes);
    open_preview(&f);
    zwe_handle created = stage(&f.session, create_op(9, 1, 0));
    stage(&f.session, move_op(f.h[0], 10, 2, 3));
    stage(&f.session, move_op(f.h[1], 11, 4, 5));
    stage(&f.session, edit_op(ZWE_DELETE, f.h[5]));
    assert(zep_step_count(&f.session) == 4);
    zep_diff_summary diff;
    assert(zep_diff(&f.session, &diff) == ZCONTRACT_OK);
    assert(diff.created_count == 1 && diff.modified_count == 2 &&
           diff.deleted_count == 1);
    assert(diff.affected_bounds.min[0] == 0.0 &&
           diff.affected_bounds.max[0] == 11.0);
    zep_entity_view view;
    assert(zep_get(&f.session, ZEP_VIEW_BASELINE, f.h[5], &view) == ZCONTRACT_OK);
    assert(zep_get(&f.session, ZEP_VIEW_PREVIEW, f.h[5], &view) ==
           ZCONTRACT_STALE_HANDLE);
    assert(zep_get(&f.session, ZEP_VIEW_PREVIEW, created, &view) == ZCONTRACT_OK);
    assert(zep_get(&f.session, ZEP_VIEW_BASELINE, created, &view) ==
           ZCONTRACT_STALE_HANDLE);
    assert(view_count(&f.session, ZEP_VIEW_BASELINE) == 6);
    assert(view_count(&f.session, ZEP_VIEW_PREVIEW) == 6);
    assert(zwe_world_digest(&f.world) == live_digest);
    assert(zep_undo_step(&f.session) == ZCONTRACT_OK);
    assert(zep_get(&f.session, ZEP_VIEW_PREVIEW, f.h[5], &view) == ZCONTRACT_OK);
    assert(zep_diff(&f.session, &diff) == ZCONTRACT_OK && diff.deleted_count == 0);
    assert(view_count(&f.session, ZEP_VIEW_PREVIEW) == 7);
    assert(zep_discard(&f.session) == ZCONTRACT_OK);
    check_zero_bytes(f.backup.bytes, sizeof f.backup.bytes);
    check_zero_bytes(f.slots, sizeof f.slots);
    check_zero_bytes(f.steps, sizeof f.steps);
    check_snapshot(&f, &before);
}

static void check_scene_entity(fixture *f, unsigned index,
                               const zep_entity_view *expected)
{
    zscene_node_t node = f->nodes[(uint32_t)f->h[index]];
    float position[3], rotation[4], scale[3];
    assert(zscene_node_get_local_trs(&f->scene, node, position, rotation, scale));
    for (unsigned i = 0; i < 3; ++i) {
        assert(position[i] == (float)expected->state.transform.position[i]);
        assert(scale[i] == (float)expected->state.transform.scale[i]);
    }
    union zscene_prop_value value;
    char asset[65], tags[17];
    asset_text(&expected->state.asset, asset);
    assert(snprintf(tags, sizeof tags, "%016" PRIx64, expected->state.tags) == 16);
    assert(zscene_prop_get(&f->scene, node, ZEP_SCENE_ASSET_PROP,
                           ZSCENE_PROP_STR, &value));
    assert(!strcmp(value.str, asset));
    assert(zscene_prop_get(&f->scene, node, ZEP_SCENE_TAGS_PROP,
                           ZSCENE_PROP_STR, &value));
    assert(!strcmp(value.str, tags));
}

static void check_diff_entries(zep_session *session, const fixture *f)
{
    uint32_t cursor = 0;
    zep_entity_diff diff;
    unsigned seen = 0;
    while (zep_diff_next(session, &cursor, &diff) == ZCONTRACT_OK) {
        assert(diff.kind == ZEP_DIFF_MODIFY);
        if (diff.handle == f->h[2])
            assert(diff.properties == ZEP_PROP_TRANSFORM);
        else if (diff.handle == f->h[3])
            assert(diff.properties == ZEP_PROP_ASSET);
        else if (diff.handle == f->h[4])
            assert(diff.properties == ZEP_PROP_TAGS);
        else
            assert(0);
        ++seen;
    }
    assert(seen == 3 && cursor == EC * 2);
}

static uint64_t scenario_commit(void)
{
    fixture f;
    live_snapshot before;
    char before_json[8192], after_json[8192];
    size_t before_len = 0, after_len = 0;
    setup_fixture(&f);
    take_snapshot(&f, &before);
    assert(zscene_inspect_json(&f.scene, ZSCENE_NODE_NULL, before_json,
                               sizeof before_json, &before_len));
    open_preview(&f);
    stage(&f.session, move_op(f.h[2], 20, 1, 2));
    zwe_op asset = edit_op(ZWE_BIND_ASSET, f.h[3]);
    memset(asset.asset.hash, 0xab, sizeof asset.asset.hash);
    stage(&f.session, asset);
    zwe_op tags = edit_op(ZWE_SET_TAGS, f.h[4]);
    tags.tags = UINT64_C(0xdeadbeef);
    stage(&f.session, tags);
    zep_diff_summary diff;
    assert(zep_diff(&f.session, &diff) == ZCONTRACT_OK);
    assert(diff.created_count == 0 && diff.modified_count == 3 &&
           diff.deleted_count == 0);
    assert(diff.affected_bounds.min[0] == 2.0 &&
           diff.affected_bounds.max[0] == 20.0);
    check_diff_entries(&f.session, &f);
    zep_entity_view expected[6];
    for (unsigned i = 0; i < 6; ++i)
        assert(zep_get(&f.session, ZEP_VIEW_PREVIEW, f.h[i], &expected[i]) ==
               ZCONTRACT_OK);
    assert(diff.preview_digest == GOLDEN_DIGEST);
    assert(zep_commit(&f.session) == ZCONTRACT_OK);
    assert(zwe_world_digest(&f.world) == diff.preview_digest);
    for (unsigned i = 0; i < 6; ++i) {
        const zwe_entity *live = zwe_world_get(&f.world, f.h[i]);
        assert(live && !memcmp(live, &expected[i].state, sizeof *live));
        check_scene_entity(&f, i, &expected[i]);
    }
    assert(zwe_undo(&f.world) == ZWE_OK);
    assert(zwe_world_digest(&f.world) == zwe_world_digest(&before.world));
    assert(!memcmp(f.entities, before.entities, sizeof f.entities));
    assert(zscene_undo(&f.scene));
    assert(zscene_update_world_transforms(&f.scene));
    assert(zscene_inspect_json(&f.scene, ZSCENE_NODE_NULL, after_json,
                               sizeof after_json, &after_len));
    assert(before_len == after_len && !strcmp(before_json, after_json));
    return diff.preview_digest;
}

static void scenario_structure(void)
{
    fixture f;
    setup_fixture(&f);
    open_preview(&f);
    zwe_handle created = stage(&f.session, create_op(30, 0, 1));
    stage(&f.session, edit_op(ZWE_DELETE, f.h[0]));
    stage(&f.session, move_op(f.h[1], 31, 2, 3));
    zep_diff_summary diff;
    assert(zep_diff(&f.session, &diff) == ZCONTRACT_OK);
    assert(zep_commit(&f.session) == ZCONTRACT_OK);
    assert(zwe_world_digest(&f.world) == diff.preview_digest);
    assert(zscene_node_count(&f.scene) == 7);
    assert(zscene_node_exists(&f.scene, f.nodes[(uint32_t)created]));
    assert(f.nodes[(uint32_t)f.h[0]] == ZSCENE_NODE_NULL);
    assert(!zwe_world_get(&f.world, f.h[0]));
}

static void scenario_commit_rollback(void)
{
    fixture f;
    live_snapshot before;
    setup_fixture(&f);
    const float position[3] = {0};
    const float rotation[4] = {0, 0, 0, 1};
    const float scale[3] = {2, 1, 1};
    assert(zscene_node_set_local_trs(&f.scene, f.root, position, rotation, scale));
    assert(zscene_update_world_transforms(&f.scene));
    open_preview(&f);
    /* The local transform fits float. Composition overflows after node creation. */
    stage(&f.session, create_op(FLT_MAX, 0, 0));
    take_snapshot(&f, &before);
    assert(zep_commit(&f.session) == ZCONTRACT_OVERFLOW);
    check_snapshot(&f, &before);
    assert(zep_step_count(&f.session) == 1);
    assert(zep_discard(&f.session) == ZCONTRACT_OK);
}

static void scenario_scene_conflict(void)
{
    fixture f;
    live_snapshot after_external;
    setup_fixture(&f);
    open_preview(&f);
    stage(&f.session, move_op(f.h[0], 40, 0, 0));
    assert(!zep_base_stale(&f.session));
    union zscene_prop_value value = {.str = "0000000000000000"};
    assert(zscene_prop_set(&f.scene, f.nodes[(uint32_t)f.h[1]],
                           ZEP_SCENE_TAGS_PROP, ZSCENE_PROP_STR, &value));
    take_snapshot(&f, &after_external);
    assert(zep_base_stale(&f.session));
    assert(zep_commit(&f.session) == ZCONTRACT_DENIED);
    check_snapshot(&f, &after_external);
    assert(zep_discard(&f.session) == ZCONTRACT_OK);
}

static void external_edit(fixture *f)
{
    zwe_op op = edit_op(ZWE_SET_TAGS, f->h[1]);
    op.tags = 777;
    assert(zwe_tx_begin(&f->world) == ZWE_OK);
    assert(zwe_tx_add(&f->world, &op, NULL) == ZWE_OK);
    assert(zwe_tx_commit(&f->world) == ZWE_OK);
}

static void validation_after_conflict(fixture *f)
{
    zep_config config = fixture_config(f);
    assert(zep_open(NULL, &config, &f->world, &f->scene, "null") ==
           ZCONTRACT_INVALID_ARG);
    open_preview(f);
    assert(zep_open(&f->session, &config, &f->world, &f->scene, "double") ==
           ZCONTRACT_DENIED);
    assert(zep_stage(&f->session, NULL, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zep_diff(&f->session, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zep_next(&f->session, ZEP_VIEW_PREVIEW, NULL, NULL) ==
           ZCONTRACT_INVALID_ARG);
    zwe_op bad = move_op(f->h[0], NAN, 0, 0);
    assert(zep_stage(&f->session, &bad, NULL) == ZCONTRACT_OUT_OF_RANGE);
    bad = move_op(f->h[0], INFINITY, 0, 0);
    assert(zep_stage(&f->session, &bad, NULL) == ZCONTRACT_OUT_OF_RANGE);
    bad = edit_op(ZWE_SET_TAGS, f->h[0] ^ (UINT64_C(1) << 32));
    assert(zep_stage(&f->session, &bad, NULL) == ZCONTRACT_STALE_HANDLE);
    bad = create_op(1, 2, 3);
    assert(zep_stage(&f->session, &bad, (zwe_handle *)f->steps) ==
           ZCONTRACT_INVALID_ARG);
    assert(zep_stage(&f->session, &bad, &bad.entity) == ZCONTRACT_INVALID_ARG);
    union { uint32_t cursor; zep_entity_diff diff; } aliased = {0};
    assert(zep_diff_next(&f->session, &aliased.cursor, &aliased.diff) ==
           ZCONTRACT_INVALID_ARG);
    assert(zep_step_count(&f->session) == 0);
    assert(zep_discard(&f->session) == ZCONTRACT_OK);
    config.slots = (zep_slot *)f->entities;
    assert(zep_open(&f->session, &config, &f->world, &f->scene, "alias") ==
           ZCONTRACT_INVALID_ARG);
    config = fixture_config(f);
    config.scene_backup = f->scene_storage.bytes;
    assert(zep_open(&f->session, &config, &f->world, &f->scene, "alias") ==
           ZCONTRACT_INVALID_ARG);
    config = fixture_config(f);
    config.scene_backup_bytes = 1;
    assert(zep_open(&f->session, &config, &f->world, &f->scene, "small") ==
           ZCONTRACT_CAPACITY);
    config = fixture_config(f);
    config.step_cap = 4;
    assert(zep_open(&f->session, &config, &f->world, &f->scene, "full") ==
           ZCONTRACT_OK);
    for (unsigned i = 0; i < 4; ++i) {
        zwe_op op = edit_op(ZWE_SET_TAGS, f->h[2]);
        op.tags = i;
        stage(&f->session, op);
    }
    uint64_t before = zwe_world_digest(&f->world);
    zwe_op extra = edit_op(ZWE_SET_TAGS, f->h[2]);
    assert(zep_stage(&f->session, &extra, NULL) == ZCONTRACT_CAPACITY);
    assert(zep_step_count(&f->session) == 4 && zwe_world_digest(&f->world) == before);
    assert(zep_discard(&f->session) == ZCONTRACT_OK);
}

static void scenario_conflict(void)
{
    fixture f;
    live_snapshot after_external;
    setup_fixture(&f);
    open_preview(&f);
    stage(&f.session, move_op(f.h[0], 40, 0, 0));
    external_edit(&f);
    take_snapshot(&f, &after_external);
    assert(zep_base_stale(&f.session));
    assert(zep_commit(&f.session) == ZCONTRACT_DENIED);
    check_snapshot(&f, &after_external);
    assert(zep_discard(&f.session) == ZCONTRACT_OK);
    check_snapshot(&f, &after_external);
    validation_after_conflict(&f);
}

int main(void)
{
    scenario_discard();
    uint64_t digest = scenario_commit();
    scenario_structure();
    scenario_commit_rollback();
    scenario_scene_conflict();
    scenario_conflict();
    printf("zeditpreview tests ok: %016" PRIx64 "\n", digest);
    return 0;
}
