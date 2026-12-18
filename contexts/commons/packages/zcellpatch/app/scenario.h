/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCP_SCENARIO_H
#define ZCP_SCENARIO_H

#include "zcellpatch/zcellpatch.h"

#include <string.h>

#define ZCP_SCENARIO_CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)

typedef struct zcp_scenario_runtime {
    zcell_record records[1];
    zcell_world cells;
    zcp_patch patches[16];
    zcp_overlay overlay;
} zcp_scenario_runtime;

typedef struct zcp_scenario_fixture {
    uint8_t base_bytes[256];
    uint8_t original_bytes[256];
    zcp_entity entities[4];
    zcp_base_cell base;
    zcp_storage storage;
    zcp_scenario_runtime current, a, b, ab, ba;
    zcp_patch scratch_a[16], scratch_b[16];
    zcp_entity composed[8];
    zag_node nodes[64];
    zag_arc arcs[8];
    uint32_t work[160];
    zag_dag graph;
    zag_tile_slot tiles[2];
    zag_binding bindings[2];
    zag_tile_link links[1];
    zag_lightdep lighting;
    uint32_t recook[64];
    zag_invalid invalid[2];
    zcp_effects effects;
    uint8_t wire[ZCP_WIRE_BYTES];
} zcp_scenario_fixture;

static zcp_scenario_fixture zcp_scenario;

static int zcp_scenario_runtime_open(zcp_scenario_runtime *runtime,
                                     const zcp_base_cell *base, uint64_t peer)
{
    static const zcell_config config = {
        .cell_size = 16, .active_radius = 16, .load_radius = 32,
        .unload_radius = 64, .max_budget_bytes = 1u << 20
    };
    memset(runtime, 0, sizeof *runtime);
    ZCP_SCENARIO_CHECK(zcell_world_init(&runtime->cells, &config,
                                        runtime->records, 1) == ZCELL_OK);
    ZCP_SCENARIO_CHECK(zcell_admit(&runtime->cells, base->coord, 4096) == ZCELL_OK);
    ZCP_SCENARIO_CHECK(zcell_transition(&runtime->cells, base->coord,
                                        ZCELL_RESIDENT) == ZCELL_OK);
    ZCP_SCENARIO_CHECK(zcp_overlay_init(&runtime->overlay, runtime->patches,
                                        16, &runtime->cells, base, peer,
                                        10000) == ZCP_OK);
    return 0;
}

static int zcp_scenario_base(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    for (size_t i = 0; i < sizeof f->base_bytes; ++i)
        f->base_bytes[i] = (uint8_t)(i * 37u + 11u);
    memcpy(f->original_bytes, f->base_bytes, sizeof f->base_bytes);
    const uint64_t ids[4] = {100, 200, 300, 400};
    const uint32_t subjects[4] = {10, 20, 30, 40};
    for (size_t i = 0; i < 4; ++i) {
        f->entities[i].entity_id = ids[i];
        f->entities[i].subject_id = subjects[i];
        f->entities[i].transform = zcp_identity_transform();
        f->entities[i].transform.position[0] = (double)i;
        f->entities[i].structure = i == 0 ? 1 : 0;
        for (size_t j = 0; j < ZAG_HASH_LEN; ++j)
            f->entities[i].asset_hash[j] = (uint8_t)(ids[i] + j);
    }
    f->base = (zcp_base_cell){.coord = {1, 0, -2}, .bytes = f->base_bytes,
                              .byte_count = sizeof f->base_bytes,
                              .entities = f->entities, .entity_count = 4};
    ZCP_SCENARIO_CHECK(zag_sha3_256(f->base.bytes, f->base.byte_count,
                                    f->base.base_hash) == ZAG_OK);
    return 0;
}

static int zcp_scenario_graph(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    ZCP_SCENARIO_CHECK(zag_dag_init(&f->graph, f->nodes, 64, f->arcs, 8,
                                    f->work, sizeof f->work) == ZAG_OK);
    const uint32_t ids[] = {10, 11, 20, 30, 40, 50};
    for (size_t i = 0; i < sizeof ids / sizeof ids[0]; ++i) {
        zag_asset asset = {.asset_id = ids[i], .version = 1, .kind = ZAG_KIND_MESH};
        ZCP_SCENARIO_CHECK(zag_add_node(&f->graph, &asset) == ZAG_OK);
    }
    ZCP_SCENARIO_CHECK(zag_add_edge(&f->graph, 10, 11) == ZAG_OK);
    ZCP_SCENARIO_CHECK(zag_lightdep_init(&f->lighting, f->tiles, 2,
                                         f->bindings, 2, f->links, 1) == ZAG_OK);
    for (uint32_t i = 0; i < 2; ++i)
        ZCP_SCENARIO_CHECK(zag_lightdep_add_tile(&f->lighting, i,
            (zag_tile){.region_id = 7, .lightmap_tile_id = 20 + i,
                       .probe_id = 30 + i}) == ZAG_OK);
    ZCP_SCENARIO_CHECK(zag_lightdep_bind(&f->lighting, 10, 0) == ZAG_OK);
    ZCP_SCENARIO_CHECK(zag_lightdep_link(&f->lighting, 0, 1) == ZAG_OK);
    f->effects = (zcp_effects){.graph = &f->graph, .lighting = &f->lighting,
        .recook = f->recook, .recook_capacity = 64,
        .light_invalidations = f->invalid, .light_capacity = 2};
    return 0;
}

static int zcp_scenario_verify(zcp_overlay *overlay)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    zcp_entity entity;
    bool present;
    ZCP_SCENARIO_CHECK(zcp_resolve(overlay, 200, &entity, &present) == ZCP_OK && present);
    ZCP_SCENARIO_CHECK(entity.transform.position[0] == 4.5 &&
                       entity.transform.position[1] == -2.25 &&
                       entity.transform.position[2] == 8.0);
    ZCP_SCENARIO_CHECK(zcp_resolve(overlay, 100, &entity, &present) == ZCP_OK &&
                       present && entity.structure == 11);
    ZCP_SCENARIO_CHECK(zcp_resolve(overlay, 500, &entity, &present) == ZCP_OK &&
                       present && entity.subject_id == 50);
    ZCP_SCENARIO_CHECK(zcp_resolve(overlay, 400, &entity, &present) == ZCP_OK && !present);
    size_t count = 0;
    ZCP_SCENARIO_CHECK(zcp_compose(overlay, f->composed, 8, &count) == ZCP_OK && count == 4);
    ZCP_SCENARIO_CHECK(f->composed[0].entity_id == 100 &&
                       f->composed[1].entity_id == 200 &&
                       f->composed[2].entity_id == 300 &&
                       f->composed[3].entity_id == 500);
    ZCP_SCENARIO_CHECK(!memcmp(f->base_bytes, f->original_bytes, sizeof f->base_bytes));
    return 0;
}

static int zcp_scenario_edits(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    zcp_mutation edit = {.operation = ZCP_MOVE, .entity_id = 200,
                         .transform = {.position = {4.5, -2.25, 8.0},
                                       .rotation = {0, 0, 0, 1}, .scale = {1, 1, 1}}};
    ZCP_SCENARIO_CHECK(zcp_edit(&f->current.overlay, &edit, 100, &f->effects) == ZCP_OK);
    edit = (zcp_mutation){.operation = ZCP_STRUCTURE, .entity_id = 100, .structure = 11};
    ZCP_SCENARIO_CHECK(zcp_edit(&f->current.overlay, &edit, 101, &f->effects) == ZCP_OK);
    ZCP_SCENARIO_CHECK(f->effects.recook_count == 2 && f->recook[0] == 10 &&
                       f->recook[1] == 11);
    ZCP_SCENARIO_CHECK(f->effects.light_count == 2 && f->invalid[0].direct &&
                       !f->invalid[1].direct && f->invalid[0].region_id == 7);
    edit = (zcp_mutation){.operation = ZCP_SPAWN, .entity_id = 500, .subject_id = 50,
        .transform = {.position = {7, 0, -3}, .rotation = {0, 0, 0, 1},
                      .scale = {1, 1, 1}}};
    for (size_t i = 0; i < ZAG_HASH_LEN; ++i) edit.asset_hash[i] = (uint8_t)(90 + i);
    ZCP_SCENARIO_CHECK(zcp_edit(&f->current.overlay, &edit, 102, &f->effects) == ZCP_OK);
    edit = (zcp_mutation){.operation = ZCP_DELETE, .entity_id = 400};
    ZCP_SCENARIO_CHECK(zcp_edit(&f->current.overlay, &edit, 103, &f->effects) == ZCP_OK);
    ZCP_SCENARIO_CHECK(!memcmp(f->base_bytes, f->original_bytes, sizeof f->base_bytes));
    return zcp_scenario_verify(&f->current.overlay);
}

static int zcp_scenario_save_restart(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    zcell_coord coord = f->base.coord;
    ZCP_SCENARIO_CHECK(zcell_transition(&f->current.cells, coord,
                                        ZCELL_EVICTING) == ZCELL_ERR_DIRTY);
    ZCP_SCENARIO_CHECK(zcp_evict(&f->current.overlay) == ZCP_ERR_DIRTY);
    ZCP_SCENARIO_CHECK(zcp_flush(&f->current.overlay, &f->storage) == ZCP_OK);
    ZCP_SCENARIO_CHECK(!zcell_find(&f->current.cells, coord)->dirty);
    ZCP_SCENARIO_CHECK(zcp_evict(&f->current.overlay) == ZCP_OK);
    ZCP_SCENARIO_CHECK(zcell_find(&f->current.cells, coord) == NULL);
    int line = zcp_scenario_runtime_open(&f->current, &f->base, 3);
    ZCP_SCENARIO_CHECK(!line);
    ZCP_SCENARIO_CHECK(zcp_reload(&f->current.overlay, f->current.patches, 16,
                                  &f->current.cells, &f->base, &f->storage,
                                  3, 10000, 1000) == ZCP_OK);
    ZCP_SCENARIO_CHECK(f->current.overlay.saved_digest ==
                       zcp_overlay_digest(&f->current.overlay));
    ZCP_SCENARIO_CHECK(!memcmp(f->base_bytes, f->original_bytes, sizeof f->base_bytes));
    return zcp_scenario_verify(&f->current.overlay);
}

static int zcp_scenario_peer_edit(zcp_scenario_runtime *runtime, double x)
{
    zcp_mutation edit = {.operation = ZCP_MOVE, .entity_id = 200,
        .transform = {.position = {x, 1, 1}, .rotation = {0, 0, 0, 1},
                      .scale = {1, 1, 1}}};
    ZCP_SCENARIO_CHECK(zcp_edit(&runtime->overlay, &edit, 2000, NULL) == ZCP_OK);
    return 0;
}

static int zcp_scenario_open_peers(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    zcp_scenario_runtime *runtimes[] = {&f->a, &f->b, &f->ab, &f->ba};
    const uint64_t peers[] = {1, 2, 1, 2};
    for (size_t i = 0; i < 4; ++i) {
        int line = zcp_scenario_runtime_open(runtimes[i], &f->base, peers[i]);
        ZCP_SCENARIO_CHECK(!line);
        ZCP_SCENARIO_CHECK(zcp_reload(&runtimes[i]->overlay, runtimes[i]->patches,
            16, &runtimes[i]->cells, &f->base, &f->storage, peers[i],
            10000, 1000) == ZCP_OK);
    }
    return 0;
}

static int zcp_scenario_merge(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    ZCP_SCENARIO_CHECK(!zcp_scenario_peer_edit(&f->a, 9));
    ZCP_SCENARIO_CHECK(!zcp_scenario_peer_edit(&f->b, -3));
    ZCP_SCENARIO_CHECK(!zcp_scenario_peer_edit(&f->ab, 9));
    ZCP_SCENARIO_CHECK(!zcp_scenario_peer_edit(&f->ba, -3));
    ZCP_SCENARIO_CHECK(zcp_merge(&f->ab.overlay, &f->b.overlay,
                                 f->scratch_a, 16, 3000, NULL) == ZCP_OK);
    ZCP_SCENARIO_CHECK(zcp_merge(&f->ba.overlay, &f->a.overlay,
                                 f->scratch_b, 16, 3000, NULL) == ZCP_OK);
    ZCP_SCENARIO_CHECK(zcp_overlay_digest(&f->ab.overlay) ==
                       zcp_overlay_digest(&f->ba.overlay));
    zcp_entity entity;
    bool present;
    ZCP_SCENARIO_CHECK(zcp_resolve(&f->ab.overlay, 200, &entity, &present) == ZCP_OK &&
                       present && entity.transform.position[0] == -3);
    ZCP_SCENARIO_CHECK(zcp_resolve(&f->ab.overlay, 400, &entity, &present) == ZCP_OK &&
                       !present);
    return 0;
}

static int zcp_scenario_tamper(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    size_t length = zcp_overlay_encode(&f->current.overlay, f->wire, sizeof f->wire);
    ZCP_SCENARIO_CHECK(length > ZCP_WIRE_HEADER);
    zcp_scenario_runtime fresh;
    ZCP_SCENARIO_CHECK(!zcp_scenario_runtime_open(&fresh, &f->base, 7));
    uint64_t before = zcp_overlay_digest(&fresh.overlay);
    ZCP_SCENARIO_CHECK(zcp_overlay_decode(&fresh.overlay, f->wire,
                                          length - 1, 1000) != ZCP_OK);
    ZCP_SCENARIO_CHECK(zcp_overlay_digest(&fresh.overlay) == before);
    f->wire[120] ^= 1;
    ZCP_SCENARIO_CHECK(zcp_overlay_decode(&fresh.overlay, f->wire,
                                          length, 1000) != ZCP_OK);
    ZCP_SCENARIO_CHECK(zcp_overlay_digest(&fresh.overlay) == before);
    f->wire[120] ^= 1;
    ZCP_SCENARIO_CHECK(zcp_overlay_decode(&fresh.overlay, f->wire,
                                          length, 1000) == ZCP_OK);
    ZCP_SCENARIO_CHECK(zcp_overlay_digest(&fresh.overlay) ==
                       zcp_overlay_digest(&f->current.overlay));
    return 0;
}

static int zcp_scenario_digest(zcp_scenario_fixture *f, uint64_t *digest)
{
    size_t length = zcp_overlay_encode(&f->ab.overlay, f->wire, sizeof f->wire);
    uint8_t payload_hash[ZAG_HASH_LEN];
    ZCP_SCENARIO_CHECK(length != 0);
    ZCP_SCENARIO_CHECK(zag_sha3_256(f->wire, length, payload_hash) == ZAG_OK);
    *digest = zcp_overlay_digest(&f->ab.overlay);
    for (size_t i = 0; i < sizeof payload_hash; ++i)
        *digest = (*digest ^ payload_hash[i]) * UINT64_C(1099511628211);
    return 0;
}

static int zcp_scenario_run(uint64_t *digest)
{
    if (!digest) return __LINE__;
    zcp_scenario_fixture *f = &zcp_scenario;
    memset(f, 0, sizeof *f);
    ZCP_SCENARIO_CHECK(!zcp_scenario_base());
    ZCP_SCENARIO_CHECK(!zcp_scenario_graph());
    ZCP_SCENARIO_CHECK(!zcp_scenario_runtime_open(&f->current, &f->base, 1));
    ZCP_SCENARIO_CHECK(!zcp_scenario_edits());
    ZCP_SCENARIO_CHECK(!zcp_scenario_save_restart());
    ZCP_SCENARIO_CHECK(!zcp_scenario_tamper());
    ZCP_SCENARIO_CHECK(!zcp_scenario_open_peers());
    ZCP_SCENARIO_CHECK(!zcp_scenario_merge());
    ZCP_SCENARIO_CHECK(!memcmp(f->base_bytes, f->original_bytes, sizeof f->base_bytes));
    return zcp_scenario_digest(f, digest);
}

#endif
