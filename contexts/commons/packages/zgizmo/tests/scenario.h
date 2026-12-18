/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGIZMO_SCENARIO_H
#define ZGIZMO_SCENARIO_H

#include "zgizmo/zgizmo.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return false; \
    } \
} while (0)

typedef struct {
    zwe_world world;
    zwe_entity live[4], staging[4];
    zwe_change edits[4], changes[32];
    zwe_journal_entry journal[16];
    zscene scene;
    unsigned char scene_storage[8192];
    zgizmo_target targets[3];
    zgizmo gizmo;
    zgizmo_entry entries[3];
} gizmo_fixture;

static const zgizmo_camera demo_camera = {
    .view_projection = {
        1, 0, 0, 0,
        0, 0.8, -0.6, 0,
        0, -0.6 * 51 / 49, -0.8 * 51 / 49, 410.0 / 49,
        0, -0.6, -0.8, 10
    },
    .eye = {0, 6, 8},
    .vertical_fov = 1.57079632679489661923
};

static zgizmo_cursor project(const zgizmo_camera *c, zgizmo_vec3 v)
{
    const double *m = c->view_projection;
    double w = m[12] * v.x + m[13] * v.y + m[14] * v.z + m[15];
    return (zgizmo_cursor){
        (m[0] * v.x + m[1] * v.y + m[2] * v.z + m[3]) / w,
        (m[4] * v.x + m[5] * v.y + m[6] * v.z + m[7]) / w
    };
}

static bool fixture_init_cap(gizmo_fixture *f, uint32_t transaction_cap)
{
    CHECK(zwe_world_init(&f->world, f->live, 4, f->staging, f->edits, transaction_cap,
                         f->changes, 32, f->journal, 16) == ZWE_OK);
    CHECK(zscene_init(&f->scene, f->scene_storage, sizeof f->scene_storage, 3, 0, 0));
    CHECK(zgizmo_init(&f->gizmo, &f->world, f->entries, 3) == ZCONTRACT_OK);
    static const float xs[] = {0, -2, 2};
    for (unsigned i = 0; i < 3; ++i) {
        CHECK(zwe_tx_begin(&f->world) == ZWE_OK);
        zwe_op op = {.type = ZWE_CREATE, .transform = zwe_transform_identity()};
        op.transform.position[0] = xs[i];
        f->targets[i] = (zgizmo_target){.min = {-0.2, -0.2, -0.2}, .max = {0.2, 0.2, 0.2}};
        CHECK(zwe_tx_add(&f->world, &op, &f->targets[i].entity) == ZWE_OK);
        CHECK(zwe_tx_commit(&f->world) == ZWE_OK);
        f->targets[i].node = zscene_node_create(&f->scene, "target", ZSCENE_NODE_NULL);
        CHECK(f->targets[i].node != ZSCENE_NODE_NULL);
        const float pos[] = {xs[i], 0, 0}, q[] = {0, 0, 0, 1}, scale[] = {1, 1, 1};
        CHECK(zscene_node_set_local_trs(&f->scene, f->targets[i].node, pos, q, scale));
    }
    CHECK(zscene_update_world_transforms(&f->scene));
    return true;
}

static bool fixture_init(gizmo_fixture *f)
{
    return fixture_init_cap(f, 4);
}

static zgizmo_settings demo_settings(zgizmo_tool tool, double step)
{
    return (zgizmo_settings){
        .tool = tool, .space = ZGIZMO_WORLD, .pivot = ZGIZMO_CENTROID,
        .snap_step = step, .visual_scale = 0.2
    };
}

static const zwe_transform *live_transform(const gizmo_fixture *f, unsigned index)
{
    return &zwe_world_get(&f->world, f->targets[index].entity)->transform;
}

static bool same_transform(const zwe_transform *a, const zwe_transform *b)
{
    return !memcmp(a->position, b->position, sizeof a->position) &&
           !memcmp(a->quaternion, b->quaternion, sizeof a->quaternion) &&
           !memcmp(a->scale, b->scale, sizeof a->scale);
}

static void digest_values(struct zcontract_digest *digest, const double *values, unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        uint64_t value = (uint64_t)llround(values[i] * 1000000);
        unsigned char bytes[8];
        for (unsigned j = 0; j < sizeof bytes; ++j)
            bytes[j] = (unsigned char)(value >> (j * 8));
        zcontract_digest_update(digest, bytes, sizeof bytes);
    }
}

static void digest_transform(struct zcontract_digest *digest, const zwe_transform *t)
{
    digest_values(digest, t->position, 3);
    digest_values(digest, t->quaternion, 4);
    digest_values(digest, t->scale, 3);
}

static bool grab(gizmo_fixture *f, const zgizmo_settings *s, zgizmo_vec3 point, zgizmo_handle wanted)
{
    zgizmo_cursor start = project(&demo_camera, point);
    zgizmo_handle h;
    CHECK(zgizmo_hover(&f->gizmo, s, &demo_camera, start, &h) == ZCONTRACT_OK);
    if (h != wanted)
        fprintf(stderr, "handle %d, expected %d\n", (int)h, (int)wanted);
    CHECK(h == wanted);
    CHECK(f->gizmo.phase == ZGIZMO_HOVER);
    CHECK(zgizmo_begin(&f->gizmo, s, &demo_camera, start) == ZCONTRACT_OK);
    CHECK(f->gizmo.phase == ZGIZMO_DRAGGING);
    return true;
}

static bool axis_translation(gizmo_fixture *f, struct zcontract_digest *digest)
{
    zgizmo *g = &f->gizmo;
    zgizmo_settings settings = demo_settings(ZGIZMO_TRANSLATE, 0.5);
    CHECK(zgizmo_click(g, &demo_camera, (zgizmo_cursor){0}, &f->scene,
                       f->targets, 3, false) == ZCONTRACT_OK);
    CHECK(g->count == 1 && g->active == f->targets[0].entity);
    zwe_transform before = *live_transform(f, 0);
    uint32_t history = f->world.journal_len;
    CHECK(grab(f, &settings, (zgizmo_vec3){1.3, 0, 0}, ZGIZMO_X));
    CHECK(zgizmo_update(g, project(&demo_camera, (zgizmo_vec3){2.13, 0, 0})) == ZCONTRACT_OK);
    zwe_handle entity;
    zwe_transform t;
    CHECK(zgizmo_preview(g, 0, &entity, &t) == ZCONTRACT_OK);
    CHECK(entity == f->targets[0].entity);
    CHECK(t.position[0] == 1 && t.position[1] == 0 && t.position[2] == 0);
    CHECK(same_transform(live_transform(f, 0), &before));
    CHECK(zgizmo_commit(g) == ZWE_OK);
    CHECK(g->phase == ZGIZMO_COMMITTED && f->world.journal_len == history + 1);
    CHECK(same_transform(live_transform(f, 0), &t));
    digest_transform(digest, live_transform(f, 0));
    CHECK(zwe_undo(&f->world) == ZWE_OK);
    CHECK(same_transform(live_transform(f, 0), &before));
    return true;
}

static bool pivot_rotation(gizmo_fixture *f, struct zcontract_digest *digest)
{
    zgizmo *g = &f->gizmo;
    zgizmo_settings settings = demo_settings(ZGIZMO_ROTATE, 0.26179938779914943654);
    for (unsigned i = 1; i < 3; ++i) {
        zgizmo_cursor cursor = project(&demo_camera, (zgizmo_vec3){i == 1 ? -2 : 2, 0, 0});
        CHECK(zgizmo_click(g, &demo_camera, cursor, &f->scene, f->targets, 3, i == 2) == ZCONTRACT_OK);
    }
    zgizmo_vec3 pivot;
    CHECK(g->count == 2 && zgizmo_pivot(g, &settings, &pivot) == ZCONTRACT_OK);
    CHECK(pivot.x == 0 && pivot.y == 0 && pivot.z == 0);
    double radius = 1.76;
    zgizmo_vec3 start = {radius * 0.8, 0, radius * 0.6};
    zgizmo_vec3 end = {radius * 0.6, 0, -radius * 0.8};
    uint64_t baseline = zwe_world_digest(&f->world);
    uint32_t pos = f->world.journal_pos;
    CHECK(grab(f, &settings, start, ZGIZMO_Y));
    CHECK(zgizmo_update(g, project(&demo_camera, end)) == ZCONTRACT_OK);
    CHECK(zgizmo_commit(g) == ZWE_OK && f->world.journal_pos == pos + 1);
    for (unsigned i = 1; i < 3; ++i) {
        const zwe_transform *t = live_transform(f, i);
        CHECK(fabs(t->position[0]) < 1e-4 && fabs(t->position[1]) < 1e-4);
        CHECK(fabs(t->position[2] - (i == 1 ? 2 : -2)) < 1e-4);
        double qnorm = hypot(hypot(t->quaternion[0], t->quaternion[1]),
                             hypot(t->quaternion[2], t->quaternion[3]));
        CHECK(fabs(qnorm - 1) < 1e-6);
        digest_transform(digest, t);
    }
    uint64_t rotated = zwe_world_digest(&f->world);
    CHECK(zwe_undo(&f->world) == ZWE_OK && zwe_world_digest(&f->world) == baseline);
    CHECK(zwe_redo(&f->world) == ZWE_OK && zwe_world_digest(&f->world) == rotated);
    CHECK(zwe_undo(&f->world) == ZWE_OK);
    return true;
}

static bool planar_cancel(gizmo_fixture *f, struct zcontract_digest *digest)
{
    zgizmo *g = &f->gizmo;
    zgizmo_settings settings = demo_settings(ZGIZMO_TRANSLATE, 0.5);
    uint64_t baseline = zwe_world_digest(&f->world);
    uint32_t history = f->world.journal_pos;
    CHECK(grab(f, &settings, (zgizmo_vec3){0.72, 0, 0.72}, ZGIZMO_XZ));
    CHECK(zgizmo_update(g, project(&demo_camera, (zgizmo_vec3){1.25, 0, 1.68})) == ZCONTRACT_OK);
    zwe_handle entity;
    zwe_transform t;
    CHECK(zgizmo_preview(g, 0, &entity, &t) == ZCONTRACT_OK);
    CHECK(t.position[0] == -1.5 && t.position[1] == 0 && t.position[2] == 1);
    digest_transform(digest, &t);
    CHECK(zgizmo_cancel(g) == ZCONTRACT_OK && g->phase == ZGIZMO_CANCELLED);
    CHECK(zwe_world_digest(&f->world) == baseline && f->world.journal_pos == history);
    return true;
}

static bool uniform_origin(gizmo_fixture *f, const zgizmo_settings *s, zgizmo_vec3 *point)
{
    zgizmo_primitive primitive[ZGIZMO_MAX_PRIMITIVES];
    size_t count;
    CHECK(zgizmo_draw(&f->gizmo, s, &demo_camera, primitive, &count) == ZCONTRACT_OK);
    CHECK(count == 7);
    for (size_t i = 0; i < count; ++i) {
        if (primitive[i].handle == ZGIZMO_UNIFORM) {
            CHECK(primitive[i].shape == ZGIZMO_CUBE);
            *point = primitive[i].origin;
            return true;
        }
    }
    return false;
}

static bool uniform_scale(gizmo_fixture *f, struct zcontract_digest *digest)
{
    zgizmo *g = &f->gizmo;
    zgizmo_settings settings = demo_settings(ZGIZMO_SCALE, 0.25);
    zgizmo_vec3 start;
    CHECK(uniform_origin(f, &settings, &start));
    CHECK(grab(f, &settings, start, ZGIZMO_UNIFORM));
    zgizmo_vec3 end = {1.51 * start.x, 1.51 * start.y, 1.51 * start.z};
    CHECK(zgizmo_update(g, project(&demo_camera, end)) == ZCONTRACT_OK);
    zwe_handle entity;
    zwe_transform t;
    CHECK(zgizmo_preview(g, 0, &entity, &t) == ZCONTRACT_OK);
    CHECK(t.scale[0] == 1.5 && t.scale[1] == 1.5 && t.scale[2] == 1.5);
    CHECK(t.position[0] == -3);
    digest_transform(digest, &t);
    CHECK(zgizmo_update(g, (zgizmo_cursor){NAN, 0}) == ZCONTRACT_INVALID_ARG);
    CHECK(zgizmo_preview(g, 0, &entity, &t) == ZCONTRACT_OK && t.scale[0] == 1.5);
    end = (zgizmo_vec3){-start.x, -start.y, -start.z};
    CHECK(zgizmo_update(g, project(&demo_camera, end)) == ZCONTRACT_OK);
    CHECK(zgizmo_commit(g) == ZWE_OK);
    for (unsigned i = 1; i < 3; ++i) {
        const zwe_transform *live = live_transform(f, i);
        for (unsigned j = 0; j < 3; ++j)
            CHECK(live->scale[j] > ZGIZMO_SCALE_EPS && live->scale[j] < 1e-6);
    }
    return true;
}

static bool invalid_inputs(gizmo_fixture *f)
{
    zgizmo *g = &f->gizmo;
    uint64_t baseline = zwe_world_digest(&f->world);
    zgizmo_camera bad = {.vertical_fov = 1};
    zgizmo_settings s = demo_settings(ZGIZMO_TRANSLATE, 0);
    zgizmo_cursor start = {0.13, 0};
    CHECK(zgizmo_begin(g, &s, &bad, start) == ZCONTRACT_INVALID_ARG);
    bad = demo_camera;
    bad.view_projection[3] = INFINITY;
    CHECK(zgizmo_begin(g, &s, &bad, start) == ZCONTRACT_INVALID_ARG);
    CHECK(zgizmo_begin(g, &s, NULL, start) == ZCONTRACT_INVALID_ARG);
    CHECK(zgizmo_begin(g, &s, &demo_camera, (zgizmo_cursor){NAN, 0}) == ZCONTRACT_INVALID_ARG);
    s.snap_step = INFINITY;
    CHECK(zgizmo_begin(g, &s, &demo_camera, start) == ZCONTRACT_INVALID_ARG);
    s.snap_step = NAN;
    CHECK(zgizmo_begin(g, &s, &demo_camera, start) == ZCONTRACT_INVALID_ARG);
    s.snap_step = 0;
    CHECK(zgizmo_select(g, ZWE_ROOT, false) == ZCONTRACT_OK);
    CHECK(zgizmo_begin(g, &s, &demo_camera, start) == ZCONTRACT_NOT_FOUND);
    CHECK(zwe_world_digest(&f->world) == baseline);
    zwe_op op = {.type = ZWE_SET_TRANSFORM, .entity = f->targets[0].entity,
                 .transform = zwe_transform_identity()};
    CHECK(zwe_tx_begin(&f->world) == ZWE_OK);
    op.transform.scale[0] = 0;
    CHECK(zwe_tx_add(&f->world, &op, NULL) == ZWE_INVALID_TRANSFORM);
    CHECK(zwe_tx_abort(&f->world) == ZWE_OK);
    CHECK(zwe_tx_begin(&f->world) == ZWE_OK);
    op.transform.scale[0] = -1;
    CHECK(zwe_tx_add(&f->world, &op, NULL) == ZWE_INVALID_TRANSFORM);
    CHECK(zwe_tx_abort(&f->world) == ZWE_OK);
    CHECK(zwe_world_digest(&f->world) == baseline);
    return true;
}

static bool run_scenario(uint64_t *out)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    gizmo_fixture f;
    CHECK(fixture_init(&f));
    CHECK(axis_translation(&f, &digest));
    CHECK(pivot_rotation(&f, &digest));
    CHECK(planar_cancel(&f, &digest));
    CHECK(uniform_scale(&f, &digest));
    CHECK(invalid_inputs(&f));
    *out = zcontract_digest_finish(&digest);
    return true;
}

#endif
