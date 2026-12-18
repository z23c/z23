/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"
#include <inttypes.h>

static bool selection(void)
{
    gizmo_fixture f;
    CHECK(fixture_init(&f));
    zgizmo *g = &f.gizmo;
    zgizmo_cursor left_a = {-0.25, -0.05}, left_b = {-0.15, 0.05};
    zgizmo_cursor right_a = {0.25, 0.05}, right_b = {0.15, -0.05};
    CHECK(zgizmo_box(g, &demo_camera, left_a, left_b, &f.scene, f.targets, 3, false) == ZCONTRACT_OK);
    CHECK(g->count == 1 && g->active == f.targets[1].entity);
    CHECK(zgizmo_box(g, &demo_camera, right_a, right_b, NULL, f.targets, 3, true) == ZCONTRACT_OK);
    CHECK(g->count == 2 && g->active == f.targets[2].entity);
    zgizmo_vec3 pivot;
    zgizmo_settings s = demo_settings(ZGIZMO_TRANSLATE, 0);
    s.pivot = ZGIZMO_ACTIVE;
    CHECK(zgizmo_pivot(g, &s, &pivot) == ZCONTRACT_OK && pivot.x == 2);
    s.pivot = ZGIZMO_CUSTOM;
    s.custom_pivot = (zgizmo_vec3){3, 2, 1};
    CHECK(zgizmo_pivot(g, &s, &pivot) == ZCONTRACT_OK);
    CHECK(pivot.x == 3 && pivot.y == 2 && pivot.z == 1);
    CHECK(zgizmo_click(g, &demo_camera, (zgizmo_cursor){0.2, 0}, &f.scene,
                       f.targets, 3, true) == ZCONTRACT_OK);
    CHECK(g->count == 1 && g->active == f.targets[1].entity);
    zgizmo small;
    zgizmo_entry only;
    CHECK(zgizmo_init(&small, &f.world, &only, 1) == ZCONTRACT_OK);
    CHECK(zgizmo_select(&small, f.targets[0].entity, false) == ZCONTRACT_OK);
    CHECK(zgizmo_box(&small, &demo_camera, left_a, right_a, &f.scene,
                     f.targets, 3, false) == ZCONTRACT_CAPACITY);
    CHECK(small.count == 1 && small.active == f.targets[0].entity);
    CHECK(only.entity == f.targets[0].entity);
    return true;
}

static bool local_hierarchy(void)
{
    gizmo_fixture f;
    CHECK(fixture_init(&f));
    zgizmo *g = &f.gizmo;
    zwe_handle parent = f.targets[0].entity, child = f.targets[2].entity;
    zwe_op op = {.type = ZWE_SET_TRANSFORM, .entity = parent,
                 .transform = zwe_transform_identity()};
    op.transform.quaternion[1] = sqrt(0.5);
    op.transform.quaternion[3] = sqrt(0.5);
    CHECK(zwe_tx_begin(&f.world) == ZWE_OK);
    CHECK(zwe_tx_add(&f.world, &op, NULL) == ZWE_OK);
    op = (zwe_op){.type = ZWE_SET_PARENT, .entity = child, .parent = parent};
    CHECK(zwe_tx_add(&f.world, &op, NULL) == ZWE_OK);
    CHECK(zwe_tx_commit(&f.world) == ZWE_OK);
    uint64_t before = zwe_world_digest(&f.world);
    CHECK(zgizmo_select(g, child, false) == ZCONTRACT_OK);
    CHECK(zgizmo_select(g, parent, true) == ZCONTRACT_OK);
    zgizmo_settings s = demo_settings(ZGIZMO_TRANSLATE, 0.5);
    s.pivot = ZGIZMO_ACTIVE;
    s.space = ZGIZMO_LOCAL;
    CHECK(grab(&f, &s, (zgizmo_vec3){1.3, 0, 0}, ZGIZMO_Z));
    CHECK(zgizmo_update(g, project(&demo_camera, (zgizmo_vec3){2.15, 0, 0})) == ZCONTRACT_OK);
    CHECK(zgizmo_commit(g) == ZWE_OK);
    const zwe_transform *p = live_transform(&f, 0), *c = live_transform(&f, 2);
    CHECK(fabs(p->position[0] - 1) < 1e-12);
    CHECK(fabs(c->position[0] - 2) < 1e-12 && fabs(c->position[2]) < 1e-12);
    CHECK(zwe_undo(&f.world) == ZWE_OK && zwe_world_digest(&f.world) == before);
    return true;
}

static bool no_op_and_stale(void)
{
    gizmo_fixture f;
    CHECK(fixture_init(&f));
    zgizmo *g = &f.gizmo;
    CHECK(zgizmo_select(g, f.targets[0].entity, false) == ZCONTRACT_OK);
    zgizmo_settings s = demo_settings(ZGIZMO_SCALE, 0);
    zgizmo_vec3 point;
    CHECK(uniform_origin(&f, &s, &point));
    zgizmo_cursor start = project(&demo_camera, point);
    uint64_t before = zwe_world_digest(&f.world);
    uint32_t history = f.world.journal_pos;
    CHECK(zgizmo_begin(g, &s, &demo_camera, start) == ZCONTRACT_OK);
    CHECK(zgizmo_update(g, start) == ZCONTRACT_OK);
    CHECK(zgizmo_commit(g) == ZWE_EMPTY && f.world.journal_pos == history);
    CHECK(zwe_world_digest(&f.world) == before);
    CHECK(zgizmo_begin(g, &s, &demo_camera, start) == ZCONTRACT_OK);
    zwe_op op = {.type = ZWE_SET_TAGS, .entity = f.targets[0].entity, .tags = 1};
    CHECK(zwe_tx_begin(&f.world) == ZWE_OK);
    CHECK(zwe_tx_add(&f.world, &op, NULL) == ZWE_OK);
    CHECK(zwe_tx_commit(&f.world) == ZWE_OK);
    CHECK(zgizmo_update(g, start) == ZCONTRACT_DENIED);
    CHECK(zgizmo_commit(g) == ZWE_INVALID_STATE);
    CHECK(zgizmo_cancel(g) == ZCONTRACT_OK);
    CHECK(zwe_undo(&f.world) == ZWE_OK && zwe_world_digest(&f.world) == before);
    CHECK(zgizmo_begin(g, &s, &demo_camera, start) == ZCONTRACT_OK);
    CHECK(zgizmo_update(g, start) == ZCONTRACT_OK && zgizmo_commit(g) == ZWE_EMPTY);
    CHECK(zwe_redo(&f.world) == ZWE_OK && zwe_world_get(&f.world, op.entity)->tags == 1);
    return true;
}

static bool alternate_handles(void)
{
    gizmo_fixture f;
    CHECK(fixture_init(&f));
    zgizmo *g = &f.gizmo;
    CHECK(zgizmo_select(g, f.targets[0].entity, false) == ZCONTRACT_OK);
    zgizmo_settings s = demo_settings(ZGIZMO_ROTATE, 0);
    CHECK(grab(&f, &s, (zgizmo_vec3){0.32, 0.16, -0.12}, ZGIZMO_TRACKBALL));
    CHECK(zgizmo_update(g, project(&demo_camera, (zgizmo_vec3){-0.5, 0.32, -0.24})) == ZCONTRACT_OK);
    CHECK(zgizmo_commit(g) == ZWE_OK);
    CHECK(fabs(live_transform(&f, 0)->quaternion[3]) < 0.99);
    CHECK(zwe_undo(&f.world) == ZWE_OK);
    s = demo_settings(ZGIZMO_SCALE, 0.25);
    CHECK(grab(&f, &s, (zgizmo_vec3){2, 0, 0}, ZGIZMO_X));
    CHECK(zgizmo_update(g, project(&demo_camera, (zgizmo_vec3){2.55, 0, 0})) == ZCONTRACT_OK);
    CHECK(zgizmo_commit(g) == ZWE_OK);
    const zwe_transform *t = live_transform(&f, 0);
    CHECK(t->scale[0] == 1.25 && t->scale[1] == 1 && t->scale[2] == 1);
    return true;
}

static bool atomic_capacity_failure(void)
{
    gizmo_fixture f;
    CHECK(fixture_init_cap(&f, 1));
    zgizmo *g = &f.gizmo;
    CHECK(zgizmo_select(g, f.targets[1].entity, false) == ZCONTRACT_OK);
    CHECK(zgizmo_select(g, f.targets[2].entity, true) == ZCONTRACT_OK);
    zgizmo_settings s = demo_settings(ZGIZMO_TRANSLATE, 0.5);
    uint64_t before = zwe_world_digest(&f.world);
    uint32_t history = f.world.journal_pos;
    CHECK(grab(&f, &s, (zgizmo_vec3){1.3, 0, 0}, ZGIZMO_X));
    CHECK(zgizmo_update(g, project(&demo_camera, (zgizmo_vec3){2.13, 0, 0})) == ZCONTRACT_OK);
    CHECK(zgizmo_commit(g) == ZWE_CAPACITY && !f.world.tx_active);
    CHECK(zwe_world_digest(&f.world) == before && f.world.journal_pos == history);
    CHECK(zgizmo_cancel(g) == ZCONTRACT_OK);
    return true;
}

static bool rejected_cameras(void)
{
    const zgizmo_camera affine = {
        .view_projection = {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1},
        .vertical_fov = 1
    };
    const zgizmo_camera pole = {
        .view_projection = {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0},
        .vertical_fov = 1
    };
    zgizmo_ray ray = {.length = 42};
    CHECK(zgizmo_ray_from_cursor(&affine, (zgizmo_cursor){0}, &ray) == ZCONTRACT_INVALID_ARG);
    CHECK(zgizmo_ray_from_cursor(&pole, (zgizmo_cursor){0}, &ray) == ZCONTRACT_INVALID_ARG);
    CHECK(ray.length == 42);
    zgizmo_camera wrong_eye = demo_camera;
    wrong_eye.eye.x = 1;
    CHECK(zgizmo_ray_from_cursor(&wrong_eye, (zgizmo_cursor){0}, &ray) == ZCONTRACT_INVALID_ARG);
    CHECK(zgizmo_ray_from_cursor(&demo_camera, (zgizmo_cursor){0}, &ray) == ZCONTRACT_OK);
    CHECK(fabs(ray.length - 49) < 1e-10);
    return true;
}

int main(void)
{
    uint64_t digest;
    if (!run_scenario(&digest) || !selection() || !local_hierarchy() ||
        !no_op_and_stale() || !alternate_handles() || !rejected_cameras() ||
        !atomic_capacity_failure())
        return 1;
    if (digest != UINT64_C(0x0c26c1c30afcc498)) {
        fprintf(stderr, "unexpected scenario digest %016" PRIx64 "\n", digest);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
