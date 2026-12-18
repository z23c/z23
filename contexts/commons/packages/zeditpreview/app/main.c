/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zeditpreview/zeditpreview.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

enum { EC = 8, TC = 16, CC = 64, JC = 16, SB = 131072 };

typedef union {
    max_align_t alignment;
    unsigned char bytes[SB];
} bytes;

typedef struct {
    zwe_world world;
    zwe_entity entities[EC], staging[EC];
    zwe_change staged[TC], changes[CC];
    zwe_journal_entry journal[JC];
    struct zscene scene;
    bytes scene_bytes, backup;
    zscene_node_t root, nodes[EC];
    zep_slot slots[EC];
    zwe_op steps[TC];
    zep_session preview;
    zwe_handle h[6];
} app_world;

typedef struct {
    zwe_world world;
    zwe_entity entities[EC], staging[EC];
    zwe_change staged[TC], changes[CC];
    zwe_journal_entry journal[JC];
    struct zscene scene;
    bytes scene_bytes;
    zscene_node_t nodes[EC];
} snapshot;

#define REQUIRE(expr) do { if (!(expr)) return false; } while (0)

static bool set_local(struct zscene *scene, zscene_node_t node, double x)
{
    float position[3] = {(float)x, 0, 0};
    float rotation[4] = {0, 0, 0, 1};
    float scale[3] = {1, 1, 1};
    return zscene_node_set_local_trs(scene, node, position, rotation, scale);
}

static bool initialize(app_world *app)
{
    memset(app, 0, sizeof *app);
    REQUIRE(zwe_world_init(&app->world, app->entities, EC, app->staging,
                           app->staged, TC, app->changes, CC,
                           app->journal, JC) == ZWE_OK);
    REQUIRE(zscene_init(&app->scene, app->scene_bytes.bytes, SB, 12, 32, 64));
    REQUIRE(zwe_tx_begin(&app->world) == ZWE_OK);
    for (unsigned i = 0; i < 6; ++i) {
        zwe_op op = {.type = ZWE_CREATE, .transform = zwe_transform_identity(),
                     .tags = 0x10u + i};
        op.transform.position[0] = (double)i;
        op.asset.hash[0] = (unsigned char)(i + 1);
        REQUIRE(zwe_tx_add(&app->world, &op, &app->h[i]) == ZWE_OK);
    }
    REQUIRE(zwe_tx_commit(&app->world) == ZWE_OK);
    app->root = zscene_node_create(&app->scene, "street", ZSCENE_NODE_NULL);
    REQUIRE(app->root != ZSCENE_NODE_NULL);
    for (unsigned i = 0; i < 6; ++i) {
        char name[16];
        REQUIRE(snprintf(name, sizeof name, "block-%u", i) > 0);
        uint32_t slot = (uint32_t)app->h[i];
        app->nodes[slot] = zscene_node_create(&app->scene, name, app->root);
        REQUIRE(app->nodes[slot] != ZSCENE_NODE_NULL);
        REQUIRE(set_local(&app->scene, app->nodes[slot], (double)i));
    }
    return zscene_update_world_transforms(&app->scene);
}

static bool open_preview(app_world *app)
{
    zep_config config = {.slots = app->slots, .steps = app->steps,
        .scene_nodes = app->nodes, .scene_root = app->root,
        .scene_backup = app->backup.bytes, .scene_backup_bytes = SB,
        .slot_cap = EC, .step_cap = TC};
    return zep_open(&app->preview, &config, &app->world, &app->scene,
                    "street-preview") == ZCONTRACT_OK;
}

static zwe_op move(zwe_handle entity, double x, double y, double z)
{
    zwe_op op = {.type = ZWE_SET_TRANSFORM, .entity = entity,
                 .transform = zwe_transform_identity()};
    op.transform.position[0] = x;
    op.transform.position[1] = y;
    op.transform.position[2] = z;
    return op;
}

static zwe_op create(void)
{
    zwe_op op = {.type = ZWE_CREATE, .transform = zwe_transform_identity(),
                 .tags = 99};
    op.transform.position[0] = 9;
    op.transform.position[1] = 1;
    op.asset.hash[0] = 42;
    return op;
}

static bool stage(app_world *app, zwe_op op)
{
    return zep_stage(&app->preview, &op, NULL) == ZCONTRACT_OK;
}

static void save_snapshot(app_world *app, snapshot *save)
{
    save->world = app->world;
    memcpy(save->entities, app->entities, sizeof app->entities);
    memcpy(save->staging, app->staging, sizeof app->staging);
    memcpy(save->staged, app->staged, sizeof app->staged);
    memcpy(save->changes, app->changes, sizeof app->changes);
    memcpy(save->journal, app->journal, sizeof app->journal);
    save->scene = app->scene;
    memcpy(save->scene_bytes.bytes, app->scene_bytes.bytes, SB);
    memcpy(save->nodes, app->nodes, sizeof app->nodes);
}

static bool same_snapshot(app_world *app, const snapshot *save)
{
    return !memcmp(&app->world, &save->world, sizeof app->world) &&
        !memcmp(app->entities, save->entities, sizeof app->entities) &&
        !memcmp(app->staging, save->staging, sizeof app->staging) &&
        !memcmp(app->staged, save->staged, sizeof app->staged) &&
        !memcmp(app->changes, save->changes, sizeof app->changes) &&
        !memcmp(app->journal, save->journal, sizeof app->journal) &&
        !memcmp(&app->scene, &save->scene, sizeof app->scene) &&
        !memcmp(app->scene_bytes.bytes, save->scene_bytes.bytes, SB) &&
        !memcmp(app->nodes, save->nodes, sizeof app->nodes);
}

static bool discard_scenario(app_world *app)
{
    snapshot before;
    save_snapshot(app, &before);
    uint64_t digest = zwe_world_digest(&app->world);
    REQUIRE(open_preview(app));
    REQUIRE(stage(app, create()));
    REQUIRE(stage(app, move(app->h[0], 10, 2, 3)));
    REQUIRE(stage(app, move(app->h[1], 11, 4, 5)));
    REQUIRE(stage(app, (zwe_op){.type = ZWE_DELETE, .entity = app->h[5]}));
    zep_diff_summary diff;
    REQUIRE(zep_diff(&app->preview, &diff) == ZCONTRACT_OK);
    REQUIRE(diff.created_count == 1 && diff.modified_count == 2 &&
            diff.deleted_count == 1);
    zep_entity_view view;
    REQUIRE(zep_get(&app->preview, ZEP_VIEW_BASELINE, app->h[5], &view) ==
            ZCONTRACT_OK);
    REQUIRE(zep_get(&app->preview, ZEP_VIEW_PREVIEW, app->h[5], &view) ==
            ZCONTRACT_STALE_HANDLE);
    REQUIRE(zwe_world_digest(&app->world) == digest);
    REQUIRE(zep_undo_step(&app->preview) == ZCONTRACT_OK);
    REQUIRE(zep_diff(&app->preview, &diff) == ZCONTRACT_OK &&
            diff.deleted_count == 0);
    REQUIRE(zep_discard(&app->preview) == ZCONTRACT_OK);
    return same_snapshot(app, &before);
}

static bool commit_scenario(app_world *app, uint64_t *golden)
{
    uint64_t baseline = zwe_world_digest(&app->world);
    REQUIRE(open_preview(app));
    REQUIRE(stage(app, move(app->h[2], 20, 1, 2)));
    zwe_op asset = {.type = ZWE_BIND_ASSET, .entity = app->h[3]};
    memset(asset.asset.hash, 0xab, sizeof asset.asset.hash);
    REQUIRE(stage(app, asset));
    zwe_op tags = {.type = ZWE_SET_TAGS, .entity = app->h[4],
                   .tags = UINT64_C(0xdeadbeef)};
    REQUIRE(stage(app, tags));
    zep_diff_summary diff;
    REQUIRE(zep_diff(&app->preview, &diff) == ZCONTRACT_OK);
    REQUIRE(diff.created_count == 0 && diff.modified_count == 3 &&
            diff.deleted_count == 0);
    *golden = diff.preview_digest;
    REQUIRE(zep_commit(&app->preview) == ZCONTRACT_OK);
    REQUIRE(zwe_world_digest(&app->world) == *golden);
    float position[3], rotation[4], scale[3];
    REQUIRE(zscene_node_get_local_trs(&app->scene,
        app->nodes[(uint32_t)app->h[2]], position, rotation, scale));
    REQUIRE(position[0] == 20.0f && position[1] == 1.0f && position[2] == 2.0f);
    union zscene_prop_value value;
    REQUIRE(zscene_prop_get(&app->scene, app->nodes[(uint32_t)app->h[4]],
                            ZEP_SCENE_TAGS_PROP, ZSCENE_PROP_STR, &value));
    REQUIRE(!strcmp(value.str, "00000000deadbeef"));
    REQUIRE(zwe_undo(&app->world) == ZWE_OK);
    REQUIRE(zwe_world_digest(&app->world) == baseline);
    REQUIRE(zscene_undo(&app->scene));
    return zscene_update_world_transforms(&app->scene);
}

static bool conflict_scenario(app_world *app)
{
    REQUIRE(open_preview(app));
    REQUIRE(stage(app, move(app->h[0], 40, 0, 0)));
    zwe_op external = {.type = ZWE_SET_TAGS, .entity = app->h[1], .tags = 777};
    REQUIRE(zwe_tx_begin(&app->world) == ZWE_OK);
    REQUIRE(zwe_tx_add(&app->world, &external, NULL) == ZWE_OK);
    REQUIRE(zwe_tx_commit(&app->world) == ZWE_OK);
    snapshot after;
    save_snapshot(app, &after);
    REQUIRE(zep_base_stale(&app->preview));
    REQUIRE(zep_commit(&app->preview) == ZCONTRACT_DENIED);
    REQUIRE(same_snapshot(app, &after));
    REQUIRE(zep_discard(&app->preview) == ZCONTRACT_OK);
    return same_snapshot(app, &after);
}

int main(void)
{
    app_world app;
    uint64_t digest = 0;
    if (!initialize(&app) || !discard_scenario(&app) ||
        !commit_scenario(&app, &digest) || !conflict_scenario(&app)) {
        fputs("zeditpreview acceptance failed\n", stderr);
        return 1;
    }
    printf("{\"scenario1\":\"pass\",\"scenario2\":\"pass\","
           "\"scenario3\":\"pass\",\"preview_digest\":\"%016" PRIx64 "\"}\n",
           digest);
    return 0;
}
