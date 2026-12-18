/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEDITPREVIEW_TEST_FIXTURE_H
#define ZEDITPREVIEW_TEST_FIXTURE_H

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zeditpreview/zeditpreview.h"

enum { EC = 8, TC = 16, CC = 64, JC = 16 };
enum { SC = 12, SP = 32, SU = 64, SB = 131072 };

typedef union {
    max_align_t alignment;
    unsigned char bytes[SB];
} scene_bytes;

typedef struct {
    zwe_world world;
    zwe_entity entities[EC], staging[EC];
    zwe_change staged[TC], changes[CC];
    zwe_journal_entry journal[JC];
    struct zscene scene;
    scene_bytes scene_storage;
    zscene_node_t root;
    zscene_node_t nodes[EC];
    zep_slot slots[EC];
    zwe_op steps[TC];
    scene_bytes backup;
    zep_session session;
    zwe_handle h[6];
} fixture;

typedef struct {
    zwe_world world;
    zwe_entity entities[EC], staging[EC];
    zwe_change staged[TC], changes[CC];
    zwe_journal_entry journal[JC];
    struct zscene scene;
    scene_bytes storage;
    zscene_node_t nodes[EC];
} live_snapshot;

static void asset_text(const zwe_asset *asset, char out[65])
{
    static const char digits[] = "0123456789abcdef";
    for (unsigned i = 0; i < 32; ++i) {
        out[i * 2] = digits[asset->hash[i] >> 4];
        out[i * 2 + 1] = digits[asset->hash[i] & 15];
    }
    out[64] = 0;
}

static void sync_scene_entity(fixture *f, zscene_node_t node,
                              const zwe_entity *entity)
{
    float position[3], rotation[4], scale[3];
    for (unsigned i = 0; i < 3; ++i) {
        position[i] = (float)entity->transform.position[i];
        scale[i] = (float)entity->transform.scale[i];
    }
    for (unsigned i = 0; i < 4; ++i)
        rotation[i] = (float)entity->transform.quaternion[i];
    assert(zscene_node_set_local_trs(&f->scene, node, position, rotation, scale));
    union zscene_prop_value value = {0};
    asset_text(&entity->asset, value.str);
    assert(zscene_prop_set(&f->scene, node, ZEP_SCENE_ASSET_PROP,
                           ZSCENE_PROP_STR, &value));
    memset(&value, 0, sizeof value);
    assert(snprintf(value.str, sizeof value.str, "%016" PRIx64,
                    entity->tags) == 16);
    assert(zscene_prop_set(&f->scene, node, ZEP_SCENE_TAGS_PROP,
                           ZSCENE_PROP_STR, &value));
}

static void setup_fixture(fixture *f)
{
    memset(f, 0, sizeof *f);
    assert(zwe_world_init(&f->world, f->entities, EC, f->staging,
                          f->staged, TC, f->changes, CC, f->journal, JC) == ZWE_OK);
    assert(zscene_init(&f->scene, f->scene_storage.bytes, SB, SC, SP, SU));
    assert(zwe_tx_begin(&f->world) == ZWE_OK);
    for (unsigned i = 0; i < 6; ++i) {
        zwe_op op = {.type = ZWE_CREATE, .transform = zwe_transform_identity(),
                     .tags = 0x10u + i};
        op.transform.position[0] = (double)i;
        op.asset.hash[0] = (unsigned char)(i + 1);
        assert(zwe_tx_add(&f->world, &op, &f->h[i]) == ZWE_OK);
    }
    assert(zwe_tx_commit(&f->world) == ZWE_OK);
    f->root = zscene_node_create(&f->scene, "street", ZSCENE_NODE_NULL);
    assert(f->root != ZSCENE_NODE_NULL);
    for (unsigned i = 0; i < 6; ++i) {
        char name[16];
        assert(snprintf(name, sizeof name, "block-%u", i) > 0);
        uint32_t slot = (uint32_t)f->h[i];
        f->nodes[slot] = zscene_node_create(&f->scene, name, f->root);
        assert(f->nodes[slot] != ZSCENE_NODE_NULL);
    }
    assert(zscene_tx_begin(&f->scene));
    for (unsigned i = 0; i < 6; ++i)
        sync_scene_entity(f, f->nodes[(uint32_t)f->h[i]],
                          zwe_world_get(&f->world, f->h[i]));
    assert(zscene_tx_commit(&f->scene));
    assert(zscene_update_world_transforms(&f->scene));
}

static zep_config fixture_config(fixture *f)
{
    return (zep_config){.slots = f->slots, .steps = f->steps,
        .scene_nodes = f->nodes, .scene_root = f->root,
        .scene_backup = f->backup.bytes, .scene_backup_bytes = SB,
        .slot_cap = EC, .step_cap = TC};
}

static void open_preview(fixture *f)
{
    zep_config config = fixture_config(f);
    assert(zep_open(&f->session, &config, &f->world, &f->scene,
                    "street-preview") == ZCONTRACT_OK);
}

static zwe_op edit_op(zwe_op_type type, zwe_handle entity)
{
    return (zwe_op){.type = type, .entity = entity};
}

static zwe_op create_op(double x, double y, double z)
{
    zwe_op op = {.type = ZWE_CREATE, .transform = zwe_transform_identity(),
                 .tags = 99};
    op.transform.position[0] = x;
    op.transform.position[1] = y;
    op.transform.position[2] = z;
    op.asset.hash[0] = 42;
    return op;
}

static zwe_op move_op(zwe_handle entity, double x, double y, double z)
{
    zwe_op op = edit_op(ZWE_SET_TRANSFORM, entity);
    op.transform = zwe_transform_identity();
    op.transform.position[0] = x;
    op.transform.position[1] = y;
    op.transform.position[2] = z;
    return op;
}

static zwe_handle stage(zep_session *session, zwe_op op)
{
    zwe_handle created = ZWE_ROOT;
    assert(zep_stage(session, &op, &created) == ZCONTRACT_OK);
    return created;
}

static void take_snapshot(fixture *f, live_snapshot *s)
{
    memcpy(&s->world, &f->world, sizeof s->world);
    memcpy(s->entities, f->entities, sizeof f->entities);
    memcpy(s->staging, f->staging, sizeof f->staging);
    memcpy(s->staged, f->staged, sizeof f->staged);
    memcpy(s->changes, f->changes, sizeof f->changes);
    memcpy(s->journal, f->journal, sizeof f->journal);
    memcpy(&s->scene, &f->scene, sizeof s->scene);
    memcpy(s->storage.bytes, f->scene_storage.bytes, SB);
    memcpy(s->nodes, f->nodes, sizeof f->nodes);
}

static void check_snapshot(fixture *f, const live_snapshot *s)
{
    assert(!memcmp(&f->world, &s->world, sizeof f->world));
    assert(!memcmp(f->entities, s->entities, sizeof f->entities));
    assert(!memcmp(f->staging, s->staging, sizeof f->staging));
    assert(!memcmp(f->staged, s->staged, sizeof f->staged));
    assert(!memcmp(f->changes, s->changes, sizeof f->changes));
    assert(!memcmp(f->journal, s->journal, sizeof f->journal));
    assert(!memcmp(&f->scene, &s->scene, sizeof f->scene));
    assert(!memcmp(f->scene_storage.bytes, s->storage.bytes, SB));
    assert(!memcmp(f->nodes, s->nodes, sizeof f->nodes));
}

static unsigned view_count(zep_session *session, zep_view view)
{
    uint32_t cursor = 0;
    unsigned count = 0;
    zep_entity_view entity;
    while (zep_next(session, view, &cursor, &entity) == ZCONTRACT_OK)
        ++count;
    assert(cursor == EC);
    return count;
}

#endif
