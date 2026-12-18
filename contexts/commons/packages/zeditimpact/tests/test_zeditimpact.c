/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"
#include <inttypes.h>

static bool anchor(fixture *f, unsigned entity, uint64_t revision)
{
    zwe_op tags = {.type = ZWE_SET_TAGS, .entity = f->entity[entity], .tags = revision};
    return zwe_tx_add(&f->world, &tags, NULL) == ZWE_OK;
}

static bool minimal_other_edits(fixture *f)
{
    f->request.phase = ZEI_PREVIEW;
    CHECK(zwe_tx_begin(&f->world) == ZWE_OK && move_entity(f, TREE, 3.25));
    zei_plan plan;
    CHECK(zei_plan_build(&f->request, &f->buffers, &plan) == ZCONTRACT_OK);
    CHECK(plan.domains == ZEI_COLLISION && plan.collision_tiles == 1 && f->cells[0] == 7);
    CHECK(plan.recook_count == 0 && plan.nav_tiles == 0 && plan.light_tiles == 0);
    CHECK(move_entity(f, TREE, 3));
    CHECK(zei_plan_build(&f->request, &f->buffers, &plan) == ZCONTRACT_OK);
    CHECK(plan.domains == 0 && plan.rebuild_cost == 0);
    CHECK(zwe_tx_abort(&f->world) == ZWE_OK);

    CHECK(zwe_tx_begin(&f->world) == ZWE_OK && move_entity(f, LAMP, 2.25));
    CHECK(zei_plan_build(&f->request, &f->buffers, &plan) == ZCONTRACT_OK);
    CHECK(plan.domains == ZEI_LIGHTING && plan.light_tiles == 1 && f->invalid[0].tile_id == 1);
    CHECK(zwe_tx_abort(&f->world) == ZWE_OK);
    return true;
}

static bool payload_history(fixture *f)
{
    zei_plan plan;
    CHECK(zwe_tx_begin(&f->world) == ZWE_OK);
    const zei_edit edits[] = {{f->entity[GROUND], ZEI_SCULPT_TERRAIN, 1, 2, {19, 4}, {19, 4}},
                             {f->entity[STREET], ZEI_EDIT_ROAD, 1, 2, {23, 4}, {23, 4}},
                             {f->entity[LAMP], ZEI_TOGGLE_LIGHT, 3, 3, {14, 1}, {14, 1}}};
    zei_request request = f->request;
    request.edits = edits;
    request.edit_count = sizeof edits / sizeof edits[0];
    CHECK(zei_plan_build(&request, &f->buffers, &plan) == ZCONTRACT_DENIED);
    CHECK(anchor(f, GROUND, 2) && anchor(f, STREET, 2));
    CHECK(zei_plan_build(&request, &f->buffers, &plan) == ZCONTRACT_OK);
    CHECK(plan.domains == (ZEI_GEOMETRY | ZEI_COLLISION | ZEI_NAVIGATION | ZEI_LIGHTING));
    CHECK(plan.recook_count == 2 && f->order[0] == GROUND_MESH && f->order[1] == STREET_MESH);
    CHECK(plan.collision_tiles == 2 && f->cells[0] == 6 && f->cells[1] == 7);
    CHECK(plan.nav_tiles == 2 && f->nav[0] == 6 && f->nav[1] == 7);
    CHECK(plan.light_tiles == 1 && f->invalid[0].tile_id == 2);
    uint64_t expected = plan.digest;
    CHECK(zwe_tx_commit(&f->world) == ZWE_OK && zwe_undo(&f->world) == ZWE_OK);
    request.phase = ZEI_UNDONE;
    CHECK(zei_plan_build(&request, &f->buffers, &plan) == ZCONTRACT_OK && plan.digest == expected);
    return true;
}

static bool failure_cases(fixture *f)
{
    CHECK(zwe_tx_begin(&f->world) == ZWE_OK && move_entity(f, DOOR, 2.25));
    zei_plan out = {.digest = 1234};
    zei_buffers short_buffer = f->buffers;
    short_buffer.recook.capacity = 1;
    CHECK(zei_plan_build(&f->request, &short_buffer, &out) == ZCONTRACT_CAPACITY);
    short_buffer = f->buffers;
    short_buffer.graph_work = f->graph_work;
    CHECK(zei_plan_build(&f->request, &short_buffer, &out) == ZCONTRACT_INVALID_ARG);
    short_buffer = f->buffers;
    short_buffer.nav.data = f->cells + 1;
    short_buffer.nav.capacity = 1;
    CHECK(zei_plan_build(&f->request, &short_buffer, &out) == ZCONTRACT_INVALID_ARG);
    short_buffer = f->buffers;
    short_buffer.subjects.data = NULL;
    CHECK(zei_plan_build(&f->request, &short_buffer, &out) == ZCONTRACT_INVALID_ARG);
    CHECK(zei_plan_build(NULL, &f->buffers, &out) == ZCONTRACT_INVALID_ARG);
    CHECK(zei_plan_build(&f->request, &f->buffers, NULL) == ZCONTRACT_INVALID_ARG);
    return out.digest == 1234;
}

static bool invalid_ids(fixture *f)
{
    zei_plan out = {.digest = 1234};
    const zei_product original = f->products[6];
    f->products[6] = (zei_product){ZEI_MESH, NODE_CAP};
    CHECK(zei_plan_build(&f->request, &f->buffers, &out) == ZCONTRACT_OUT_OF_RANGE);
    f->products[6].id = 0;
    CHECK(zei_plan_build(&f->request, &f->buffers, &out) == ZCONTRACT_NOT_FOUND);
    f->products[6] = (zei_product){ZEI_NAV_TILE, f->request.nav_capacity};
    CHECK(zei_plan_build(&f->request, &f->buffers, &out) == ZCONTRACT_OUT_OF_RANGE);
    f->products[6] = original;
    f->bindings[TREE].entity += UINT64_C(1) << 40;
    zei_request request = f->request;
    request.binding_count = TREE + 1;
    CHECK(zei_plan_build(&request, &f->buffers, &out) == ZCONTRACT_STALE_HANDLE);
    f->bindings[TREE].entity = f->entity[TREE];
    CHECK(zwe_tx_abort(&f->world) == ZWE_OK);
    return out.digest == 1234;
}

static bool bounce_and_dedup(fixture *f)
{
    CHECK(zwe_tx_begin(&f->world) == ZWE_OK && anchor(f, WALL, 3));
    zei_plan direct, bounce, reordered;
    const zei_edit edits[] = {{f->entity[WALL], ZEI_EDIT_MATERIAL, 1, 2, {0, 3}, {0, 3}},
                             {f->entity[WALL], ZEI_EDIT_TEXTURE, 2, 3, {0, 3}, {0, 3}}};
    zei_request r = f->request;
    r.edits = edits;
    r.edit_count = 2;
    CHECK(zei_plan_build(&r, &f->buffers, &direct) == ZCONTRACT_OK && direct.light_tiles == 1);
    r.indirect_lighting = true;
    CHECK(zei_plan_build(&r, &f->buffers, &bounce) == ZCONTRACT_OK && bounce.light_tiles == 2);
    CHECK(f->invalid[0].direct == 1 && f->invalid[1].tile_id == 1 && f->invalid[1].direct == 0);
    CHECK(bounce.hotload_count == 1 && bounce.recook_count == 5);
    zei_product tmp = f->products[0];
    f->products[0] = f->products[1];
    f->products[1] = tmp;
    CHECK(zei_plan_build(&r, &f->buffers, &reordered) == ZCONTRACT_OK);
    CHECK(reordered.digest == bounce.digest && bounce.digest != direct.digest);
    CHECK(zwe_tx_abort(&f->world) == ZWE_OK);
    return true;
}

static bool shared_wall_and_child(fixture *f)
{
    CHECK(zwe_tx_begin(&f->world) == ZWE_OK);
    zwe_op attach = {.type = ZWE_SET_PARENT, .entity = f->entity[LAMP], .parent = f->entity[WALL]};
    CHECK(zwe_tx_add(&f->world, &attach, NULL) == ZWE_OK && zwe_tx_commit(&f->world) == ZWE_OK);
    CHECK(zwe_tx_begin(&f->world) == ZWE_OK && move_entity(f, WALL, 0.5));
    zei_plan plan;
    zei_request missing_child = f->request;
    missing_child.binding_count = LAMP;
    CHECK(zei_plan_build(&missing_child, &f->buffers, &plan) == ZCONTRACT_NOT_FOUND);
    CHECK(zei_plan_build(&f->request, &f->buffers, &plan) == ZCONTRACT_OK);
    CHECK(plan.domains == (ZEI_GEOMETRY | ZEI_COLLISION | ZEI_NAVIGATION | ZEI_LIGHTING));
    CHECK(plan.collision_tiles == 1 && f->cells[0] == 1 && plan.nav_tiles == 1 && f->nav[0] == 2);
    CHECK(plan.light_tiles == 2 && f->invalid[0].tile_id == 0 && f->invalid[1].tile_id == 1);
    CHECK(zwe_tx_abort(&f->world) == ZWE_OK);
    return true;
}

static bool create_coverage(fixture *f)
{
    CHECK(zwe_tx_begin(&f->world) == ZWE_OK);
    zwe_op create = {.type = ZWE_CREATE, .transform = zwe_transform_identity()};
    create.transform.position[0] = 9.0;
    zwe_handle created = 0;
    CHECK(zwe_tx_add(&f->world, &create, &created) == ZWE_OK && created != 0);
    zei_plan plan;
    CHECK(zei_plan_build(&f->request, &f->buffers, &plan) == ZCONTRACT_NOT_FOUND);
    zei_binding extra[8];
    memcpy(extra, f->request.bindings, f->request.binding_count * sizeof extra[0]);
    extra[f->request.binding_count] = (zei_binding){
        .entity = created, .kind = ZEI_STRUCTURE, .after = {0, 6}
    };
    zei_request bound = f->request;
    bound.bindings = extra;
    bound.binding_count = f->request.binding_count + 1;
    CHECK(zei_plan_build(&bound, &f->buffers, &plan) == ZCONTRACT_OK);
    CHECK((plan.domains & (ZEI_GEOMETRY | ZEI_COLLISION | ZEI_NAVIGATION)) ==
          (ZEI_GEOMETRY | ZEI_COLLISION | ZEI_NAVIGATION));
    CHECK(plan.collision_tiles == 1 && plan.nav_tiles == 1);
    CHECK(zwe_tx_abort(&f->world) == ZWE_OK);
    return true;
}

static bool verify(void)
{
    fixture scene;
    uint64_t texture, doorway;
    CHECK(setup(&scene));
    uint32_t work[sizeof scene.graph_work / sizeof scene.graph_work[0]];
    memcpy(work, scene.graph_work, sizeof work);
    uint8_t before[ZAG_HASH_LEN], after[ZAG_HASH_LEN];
    CHECK(zag_digest(&scene.graph, before) == ZAG_OK);
    CHECK(texture_and_history(&scene, &texture) && structural_move(&scene, &doorway));
    CHECK(minimal_other_edits(&scene) && payload_history(&scene));
    CHECK(failure_cases(&scene) && invalid_ids(&scene));
    CHECK(bounce_and_dedup(&scene) && shared_wall_and_child(&scene));
    CHECK(create_coverage(&scene));
    CHECK(zag_digest(&scene.graph, after) == ZAG_OK && !memcmp(before, after, sizeof before));
    CHECK(!memcmp(work, scene.graph_work, sizeof work));
    uint64_t digest = scenario_digest(texture, doorway);
    CHECK(digest == UINT64_C(0xc0b76ae51d20490e));
    printf("%016" PRIx64 "\n", digest);
    return true;
}

int main(void)
{
    return verify() ? 0 : 1;
}
