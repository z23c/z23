/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEI_SCENARIO_H
#define ZEI_SCENARIO_H

#include "zeditimpact/zeditimpact.h"
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); return false; } \
} while (0)

enum { NODE_CAP = 12, ENTITY_CAP = 8 };
enum { WALL, DOOR, LAMP, TREE, GROUND, STREET, ENTITY_COUNT };
enum { WALL_MESH = 1, BRICK_MATERIAL, ROOM_A_PROBE, ROOM_A_MAP, ROOM_B_MAP,
       BRICK_TEXTURE, DOOR_MESH, LAMP_ASSET, TREE_MESH, GROUND_MESH, STREET_MESH };

typedef struct {
    zwe_world world;
    zwe_entity entities[ENTITY_CAP], staging[ENTITY_CAP];
    zwe_change staged[12], changes[32];
    zwe_journal_entry journal[8];
    zwe_handle entity[ENTITY_COUNT];
    zag_dag graph;
    zag_node nodes[NODE_CAP];
    zag_arc arcs[12];
    uint32_t graph_work[2 * NODE_CAP + 1], planner_work[2 * NODE_CAP + 1];
    zag_lightdep lighting;
    zag_tile_slot tiles[3];
    zag_binding light_bindings[8];
    zag_tile_link links[2];
    zhotload manager;
    zhotload_slot slots[2];
    zhotload_revision revisions[8];
    zhotload_candidate staged_revisions[2];
    zcontract_handle material;
    zei_request request;
    zei_binding bindings[ENTITY_COUNT];
    zei_product products[27];
    zei_buffers buffers;
    zei_delta deltas[ENTITY_CAP];
    uint32_t order[NODE_CAP], roots[NODE_CAP], subjects[NODE_CAP], cells[8], nav[8];
    zag_invalid invalid[3];
    zcontract_handle swaps[2];
} fixture;

static bool build_assets(fixture *f)
{
    CHECK(zag_dag_init(&f->graph, f->nodes, NODE_CAP, f->arcs, 12,
                       f->graph_work, sizeof f->graph_work) == ZAG_OK);
    const uint8_t kinds[] = {ZAG_KIND_MESH, ZAG_KIND_MATERIAL, ZAG_KIND_PROBE,
        ZAG_KIND_TEXTURE, ZAG_KIND_TEXTURE, ZAG_KIND_TEXTURE, ZAG_KIND_MESH,
        ZAG_KIND_LIGHT, ZAG_KIND_MESH, ZAG_KIND_MESH, ZAG_KIND_MESH};
    for (uint32_t i = NODE_CAP - 1; i > 0; --i) {
        zag_asset asset = {.asset_id = i, .version = 1, .kind = kinds[i - 1],
                           .content_hash = {(uint8_t)i}};
        CHECK(zag_add_node(&f->graph, &asset) == ZAG_OK);
    }
    CHECK(zag_add_edge(&f->graph, DOOR_MESH, ROOM_B_MAP) == ZAG_OK);
    CHECK(zag_add_edge(&f->graph, ROOM_A_MAP, ROOM_A_PROBE) == ZAG_OK);
    CHECK(zag_add_edge(&f->graph, WALL_MESH, ROOM_A_MAP) == ZAG_OK);
    CHECK(zag_add_edge(&f->graph, BRICK_MATERIAL, WALL_MESH) == ZAG_OK);
    CHECK(zag_add_edge(&f->graph, BRICK_TEXTURE, BRICK_MATERIAL) == ZAG_OK);
    CHECK(zag_add_edge(&f->graph, DOOR_MESH, ROOM_A_MAP) == ZAG_OK);
    CHECK(zag_lightdep_init(&f->lighting, f->tiles, 3, f->light_bindings, 8,
                            f->links, 2) == ZAG_OK);
    CHECK(zag_lightdep_add_tile(&f->lighting, 2, (zag_tile){30, 301, 302}) == ZAG_OK);
    CHECK(zag_lightdep_add_tile(&f->lighting, 0, (zag_tile){10, 101, 102}) == ZAG_OK);
    CHECK(zag_lightdep_add_tile(&f->lighting, 1, (zag_tile){20, 201, 202}) == ZAG_OK);
    CHECK(zag_lightdep_bind(&f->lighting, DOOR_MESH, 1) == ZAG_OK);
    CHECK(zag_lightdep_bind(&f->lighting, DOOR_MESH, 0) == ZAG_OK);
    CHECK(zag_lightdep_bind(&f->lighting, BRICK_TEXTURE, 0) == ZAG_OK);
    CHECK(zag_lightdep_bind(&f->lighting, LAMP_ASSET, 1) == ZAG_OK);
    CHECK(zag_lightdep_bind(&f->lighting, TREE_MESH, 2) == ZAG_OK);
    CHECK(zag_lightdep_bind(&f->lighting, GROUND_MESH, 2) == ZAG_OK);
    CHECK(zag_lightdep_bind(&f->lighting, STREET_MESH, 2) == ZAG_OK);
    CHECK(zag_lightdep_link(&f->lighting, 0, 1) == ZAG_OK);
    return true;
}

static void setup_planner(fixture *f)
{
    const zei_product products[] = {
        {ZEI_SURFACE, BRICK_TEXTURE}, {ZEI_LIGHT_SUBJECT, BRICK_TEXTURE},
        {ZEI_ARTIFACT, f->material}, {ZEI_MESH, WALL_MESH}, {ZEI_CELL, 1}, {ZEI_NAV_TILE, 2},
        {ZEI_MESH, DOOR_MESH}, {ZEI_CELL, 1}, {ZEI_NAV_TILE, 2}, {ZEI_LIGHT_SUBJECT, DOOR_MESH},
        {ZEI_LIGHT_SUBJECT, DOOR_MESH}, {ZEI_NAV_TILE, 3}, {ZEI_CELL, 2}, {ZEI_MESH, DOOR_MESH},
        {ZEI_LIGHT_SUBJECT, LAMP_ASSET},
        {ZEI_MESH, TREE_MESH}, {ZEI_CELL, 7}, {ZEI_NAV_TILE, 7}, {ZEI_LIGHT_SUBJECT, TREE_MESH},
        {ZEI_MESH, GROUND_MESH}, {ZEI_CELL, 6}, {ZEI_NAV_TILE, 6}, {ZEI_LIGHT_SUBJECT, GROUND_MESH},
        {ZEI_MESH, STREET_MESH}, {ZEI_LIGHT_SUBJECT, STREET_MESH}, {ZEI_CELL, 7}, {ZEI_NAV_TILE, 7},
    };
    memcpy(f->products, products, sizeof products);
    zei_binding bindings[] = {
        {f->entity[WALL], ZEI_STRUCTURE, {0, 6}, {0, 6}},
        {f->entity[DOOR], ZEI_STRUCTURE, {6, 4}, {10, 4}},
        {f->entity[LAMP], ZEI_LIGHT, {14, 1}, {14, 1}},
        {f->entity[TREE], ZEI_PROP, {15, 4}, {15, 4}},
        {f->entity[GROUND], ZEI_TERRAIN, {19, 4}, {19, 4}},
        {f->entity[STREET], ZEI_ROAD, {23, 4}, {23, 4}},
    };
    memcpy(f->bindings, bindings, sizeof bindings);
    f->request = (zei_request){
        .world = &f->world, .graph = &f->graph, .lighting = &f->lighting,
        .bindings = f->bindings, .binding_count = ENTITY_COUNT,
        .products = f->products, .product_count = sizeof products / sizeof products[0],
        .cell_capacity = 8, .nav_capacity = 8, .phase = ZEI_PREVIEW,
    };
    f->buffers = (zei_buffers){
        .recook = {f->order, NODE_CAP}, .cells = {f->cells, 8}, .nav = {f->nav, 8},
        .lighting = f->invalid, .light_capacity = 3, .hotload = f->swaps, .hotload_capacity = 2,
        .roots = {f->roots, NODE_CAP}, .subjects = {f->subjects, NODE_CAP},
        .deltas = f->deltas, .delta_capacity = ENTITY_CAP,
        .graph_work = f->planner_work, .graph_work_bytes = sizeof f->planner_work,
    };
}

static bool accept_material(const zhotload_candidate *candidate, void *context)
{
    const zcontract_handle *material = context;
    return candidate->asset_id == *material && candidate->byte_size == 32;
}

static bool setup(fixture *f)
{
    CHECK(build_assets(f));
    CHECK(zwe_world_init(&f->world, f->entities, ENTITY_CAP, f->staging, f->staged,
                         12, f->changes, 32, f->journal, 8) == ZWE_OK);
    CHECK(zwe_tx_begin(&f->world) == ZWE_OK);
    for (unsigned i = 0; i < ENTITY_COUNT; ++i) {
        zwe_op op = {.type = ZWE_CREATE, .transform = zwe_transform_identity()};
        op.transform.position[0] = (double)i;
        if (i == WALL) op.asset.hash[0] = BRICK_TEXTURE;
        CHECK(zwe_tx_add(&f->world, &op, &f->entity[i]) == ZWE_OK);
    }
    CHECK(zwe_tx_commit(&f->world) == ZWE_OK);
    f->material = zcontract_handle_pack(BRICK_MATERIAL, 1, 1);
    setup_planner(f);
    CHECK(zhotload_init(&f->manager, f->slots, 2, f->revisions, 8,
                        f->staged_revisions, 2, NULL, 0) == ZHOTLOAD_OK);
    zhotload_candidate initial = {f->material, 1, {1}, 32, NULL, 0};
    CHECK(zhotload_tx_begin(&f->manager) == ZHOTLOAD_OK);
    CHECK(zhotload_stage(&f->manager, &initial) == ZHOTLOAD_OK);
    CHECK(zhotload_tx_validate(&f->manager, accept_material, &f->material) == ZHOTLOAD_OK);
    CHECK(zhotload_tx_commit(&f->manager, 1, 1) == ZHOTLOAD_OK);
    return true;
}

static bool move_entity(fixture *f, unsigned entity, double x)
{
    const zwe_entity *e = zwe_world_get(&f->world, f->entity[entity]);
    CHECK(e);
    zwe_op op = {.type = ZWE_SET_TRANSFORM, .entity = f->entity[entity], .transform = e->transform};
    op.transform.position[0] = x;
    CHECK(zwe_tx_add(&f->world, &op, NULL) == ZWE_OK);
    return true;
}

static bool texture_and_history(fixture *f, uint64_t *digest)
{
    uint64_t world = zwe_world_digest(&f->world);
    uint64_t revisions = zhotload_table_digest(&f->manager);
    const zei_edit texture = {f->entity[WALL], ZEI_EDIT_TEXTURE, 1, 2, {0, 3}, {0, 3}};
    f->request.edits = &texture;
    f->request.edit_count = 1;
    CHECK(zwe_tx_begin(&f->world) == ZWE_OK);
    zwe_op bind = {.type = ZWE_BIND_ASSET, .entity = f->entity[WALL], .asset = {{8, 1}}};
    CHECK(zwe_tx_add(&f->world, &bind, NULL) == ZWE_OK);
    zei_plan plan;
    CHECK(zei_plan_build(&f->request, &f->buffers, &plan) == ZCONTRACT_OK);
    CHECK(plan.domains == (ZEI_LIGHTING | ZEI_HOTLOAD));
    const uint32_t expected[] = {BRICK_TEXTURE, BRICK_MATERIAL, WALL_MESH, ROOM_A_MAP, ROOM_A_PROBE};
    CHECK(plan.recook_count == 5 && !memcmp(f->order, expected, sizeof expected));
    CHECK(plan.collision_tiles == 0 && plan.nav_tiles == 0 && plan.hotload_count == 1);
    CHECK(plan.light_tiles == 1 && f->invalid[0].region_id == 10 && f->invalid[0].direct);
    CHECK(f->invalid[0].lightmap_tile_id == 101 && f->invalid[0].probe_id == 102);
    CHECK(plan.rebuild_cost == 54 && f->swaps[0] == f->material);
    CHECK(zwe_world_digest(&f->world) == world && zhotload_table_digest(&f->manager) == revisions);
    *digest = plan.digest;

    zhotload_candidate swap = {f->material, 2, {2}, 32, NULL, 0};
    CHECK(zwe_tx_commit(&f->world) == ZWE_OK);
    CHECK(zei_stage_hotload(&f->manager, &f->buffers, &plan, &swap, 1,
                            accept_material, &f->material) == ZHOTLOAD_OK);
    CHECK(zhotload_tx_commit(&f->manager, 2, 2) == ZHOTLOAD_OK);
    CHECK(zwe_world_digest(&f->world) != world && zhotload_table_digest(&f->manager) != revisions);
    f->request.phase = ZEI_COMMITTED;
    CHECK(zei_plan_build(&f->request, &f->buffers, &plan) == ZCONTRACT_OK && plan.digest == *digest);
    CHECK(zwe_undo(&f->world) == ZWE_OK);
    f->request.phase = ZEI_UNDONE;
    CHECK(zei_plan_build(&f->request, &f->buffers, &plan) == ZCONTRACT_OK && plan.digest == *digest);
    CHECK(zhotload_can_rollback(&f->manager, f->swaps[0]));
    CHECK(zhotload_rollback(&f->manager, f->swaps[0], 3, 3) == ZHOTLOAD_OK);
    CHECK(zwe_world_digest(&f->world) == world && zhotload_table_digest(&f->manager) == revisions);
    CHECK(zwe_redo(&f->world) == ZWE_OK);
    f->request.phase = ZEI_REDONE;
    CHECK(zei_plan_build(&f->request, &f->buffers, &plan) == ZCONTRACT_OK && plan.digest == *digest);
    CHECK(zwe_undo(&f->world) == ZWE_OK);
    f->request.edits = NULL;
    f->request.edit_count = 0;
    return true;
}

static bool structural_move(fixture *f, uint64_t *digest)
{
    uint64_t baseline = zwe_world_digest(&f->world);
    f->request.phase = ZEI_PREVIEW;
    CHECK(zwe_tx_begin(&f->world) == ZWE_OK && move_entity(f, DOOR, 2.5));
    zei_plan plan;
    CHECK(zei_plan_build(&f->request, &f->buffers, &plan) == ZCONTRACT_OK);
    CHECK(plan.domains == (ZEI_GEOMETRY | ZEI_COLLISION | ZEI_NAVIGATION | ZEI_LIGHTING));
    const uint32_t expected[] = {DOOR_MESH, ROOM_A_MAP, ROOM_A_PROBE, ROOM_B_MAP};
    CHECK(plan.recook_count == 4 && !memcmp(f->order, expected, sizeof expected));
    CHECK(plan.light_tiles == 2 && f->invalid[0].tile_id == 0 && f->invalid[1].tile_id == 1);
    CHECK(f->invalid[1].region_id == 20 && f->invalid[1].probe_id == 202);
    CHECK(plan.collision_tiles == 2 && f->cells[0] == 1 && f->cells[1] == 2);
    CHECK(plan.nav_tiles == 2 && f->nav[0] == 2 && f->nav[1] == 3);
    CHECK(plan.hotload_count == 0 && plan.rebuild_cost == 74);
    CHECK(zwe_world_digest(&f->world) == baseline);
    *digest = plan.digest;
    CHECK(zwe_tx_commit(&f->world) == ZWE_OK && zwe_undo(&f->world) == ZWE_OK);
    f->request.phase = ZEI_UNDONE;
    CHECK(zei_plan_build(&f->request, &f->buffers, &plan) == ZCONTRACT_OK && plan.digest == *digest);
    CHECK(zwe_world_digest(&f->world) == baseline);
    return true;
}

static uint64_t scenario_digest(uint64_t texture, uint64_t doorway)
{
    return (texture ^ (doorway << 1) ^ (doorway >> 63)) * UINT64_C(1099511628211);
}

#endif
