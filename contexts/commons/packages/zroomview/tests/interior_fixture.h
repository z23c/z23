/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRV_INTERIOR_FIXTURE_H
#define ZRV_INTERIOR_FIXTURE_H

#include "zroomview/zroomview.h"

#include <math.h>
#include <stdio.h>

enum { LIVING, HALL, BATH, ROOM_COUNT };
enum { HALL_FURNITURE, BEHIND_MIRROR, OUTSIDE_DOOR, LIVING_WALL, LIVING_FURNITURE,
       HALL_WALL, OBJECT_COUNT };
enum { LIVING_DOOR, BATH_DOOR, DOOR_COUNT };
enum { MIRROR, SECOND_MIRROR, MIRROR_COUNT };
enum { PASS_COUNT = 4, SHADOW_SIDE = 16, SHADOW_PAGE_TEXELS = 8 };

typedef struct {
    zprt_graph graph;
    zprt_cell cells[ROOM_COUNT];
    zprt_portal portals[DOOR_COUNT];
    zrv_reflector mirrors[MIRROR_COUNT];
    zrv_scene scene;
    zrv_pass passes[PASS_COUNT];
    zprt_room_vis rooms[PASS_COUNT][ROOM_COUNT];
    bool objects[PASS_COUNT][OBJECT_COUNT];
    zrv_reflection choices[PASS_COUNT][MIRROR_COUNT];
    uint32_t queue[2 * ROOM_COUNT];
    zrv_workspace work;
    zvsm_cascade cascade;
    bool pages[SHADOW_SIDE * SHADOW_SIDE];
    zrv_shadow shadow;
    zrv_result result;
} interior;

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return false; \
    } \
} while (0)

static const zrv_object interior_objects[OBJECT_COUNT] = {
    [HALL_FURNITURE] = {{{0.2f, -0.3f, 5.8f}, {0.6f, 0.3f, 6.2f}}, HALL},
    [BEHIND_MIRROR] = {{{-0.3f, -0.3f, -1.2f}, {0.3f, 0.3f, -0.8f}}, BATH},
    [OUTSIDE_DOOR] = {{{3.3f, -0.2f, 5.9f}, {3.6f, 0.2f, 6.1f}}, HALL},
    [LIVING_WALL] = {{{-1.4f, -0.8f, 10.6f}, {-1.1f, 0.8f, 10.9f}}, LIVING},
    [LIVING_FURNITURE] = {{{-0.2f, -0.2f, 9.8f}, {0.2f, 0.2f, 10.2f}}, LIVING},
    [HALL_WALL] = {{{-1, -0.8f, 5.6f}, {-0.8f, 0.8f, 5.9f}}, HALL}
};

static bool fixture_door(interior *f, uint32_t a, uint32_t b, float z)
{
    zprt_portal_desc p = {
        .verts = {{-1.25f, -1.25f, z}, {1.25f, -1.25f, z},
                  {1.25f, 1.25f, z}, {-1.25f, 1.25f, z}},
        .vert_count = 4, .cell_a = a, .cell_b = b, .open = true
    };
    uint32_t id;
    return zprt_add_portal(&f->graph, &p, &id) == ZPRT_OK;
}

static bool interior_init(interior *f)
{
    *f = (interior){0};
    CHECK(zprt_graph_init(&f->graph, f->cells, ROOM_COUNT, f->portals, DOOR_COUNT) == ZPRT_OK);
    for (uint32_t i = 0; i < ROOM_COUNT; ++i) {
        float z = 4.0f * (ROOM_COUNT - 1 - i);
        zprt_aabb box = {{-4, -2, z}, {4, 2, z + 4}};
        uint32_t id;
        CHECK(zprt_add_cell(&f->graph, &box, &id) == ZPRT_OK);
    }
    CHECK(fixture_door(f, LIVING, HALL, 8));
    CHECK(fixture_door(f, HALL, BATH, 4));
    f->mirrors[MIRROR] = (zrv_reflector){
        .quad = {{-1.85f, -1.4f, 0}, {1.2f, -1.4f, 0}, {1.2f, 1.4f, 0}, {-1.85f, 1.4f, 0}},
        .plane = {{0, 0, 1}, 0}, .room = BATH, .planar_max_roughness = 0.5f
    };
    f->mirrors[SECOND_MIRROR] = (zrv_reflector){
        .quad = {{1.3f, -0.4f, 0}, {1.65f, -0.4f, 0}, {1.65f, 0.4f, 0}, {1.3f, 0.4f, 0}},
        .plane = {{0, 0, 1}, 0}, .room = BATH, .planar_max_roughness = 0.5f
    };
    f->scene = (zrv_scene){&f->graph, interior_objects, f->mirrors, OBJECT_COUNT, MIRROR_COUNT};
    for (uint32_t i = 0; i < PASS_COUNT; ++i)
        f->passes[i] = (zrv_pass){.rooms = f->rooms[i], .objects = f->objects[i],
                                 .reflectors = f->choices[i]};
    f->work = (zrv_workspace){f->queue, 2 * ROOM_COUNT, ZPRT_MAX_DEPTH};
    CHECK(zvsm_clipmap((zvsm_vec){0, 0, 4}, (zvsm_vec){0, 1, 0},
                      0.125, SHADOW_PAGE_TEXELS, SHADOW_SIDE, 32, &f->cascade, 1));
    f->shadow = (zrv_shadow){&f->cascade, 1, SHADOW_SIDE, f->pages, SHADOW_SIDE * SHADOW_SIDE};
    f->result = (zrv_result){.passes = f->passes, .pass_capacity = PASS_COUNT,
                            .reflection_budget = 1, .reflection_depth = 1, .shadow = &f->shadow};
    return true;
}

static bool fixture_camera(float z, float direction, zrv_camera *out)
{
    const float eye[3] = {0, 0, z}, to[3] = {0, 0, z + direction}, up[3] = {0, 1, 0};
    *out = (zrv_camera){.eye = {0, 0, z}, .viewport = {-1, -1, 1, 1}, .near_margin = 0.1f};
    return zrender_camera_perspective(&out->matrices, 1.6f, 1.2f, 0.1f, 40, eye, to, up);
}

static double near_depth(const zrv_camera *cam, double z)
{
    const float *vp = cam->matrices.view_proj;
    return ((double)vp[10] + vp[11]) * z + vp[14] + vp[15];
}

static uint64_t tally(uint64_t hash, uint32_t value)
{
    return (hash ^ value) * UINT64_C(1099511628211);
}

static void digest_view(const interior *f, uint64_t *digest)
{
    *digest = tally(*digest, f->result.pass_count);
    for (uint32_t p = 0; p < f->result.pass_count; ++p) {
        for (uint32_t i = 0; i < ROOM_COUNT; ++i)
            *digest = tally(*digest, f->rooms[p][i].visible);
        for (uint32_t i = 0; i < OBJECT_COUNT; ++i)
            *digest = tally(*digest, f->objects[p][i]);
        for (uint32_t i = 0; i < MIRROR_COUNT; ++i)
            *digest = tally(*digest, f->choices[p][i].tier);
        *digest = tally(*digest, f->passes[p].flip_winding);
    }
    for (unsigned i = 0; i < SHADOW_SIDE * SHADOW_SIDE; ++i)
        *digest = tally(*digest, f->pages[i]);
}

static bool request_pages(const interior *f, unsigned *count, bool hall_expected)
{
    zvsm_table table;
    zvsm_page pages[SHADOW_SIDE * SHADOW_SIDE];
    zvsm_origin origin;
    CHECK(zvsm_init(&table, pages, SHADOW_SIDE * SHADOW_SIDE, &origin,
                    1, SHADOW_SIDE, SHADOW_SIDE * SHADOW_SIDE, (zvsm_vec){0, 1, 0}));
    CHECK(zvsm_scroll(&table, 0, f->cascade.x, f->cascade.y));
    *count = 0;
    for (int32_t y = 0; y < SHADOW_SIDE; ++y)
        for (int32_t x = 0; x < SHADOW_SIDE; ++x)
            if (f->pages[y * SHADOW_SIDE + x]) {
                CHECK(zvsm_request(&table, 0, origin.x + x, origin.y + y));
                ++*count;
            }
    /* Interior point of HALL_FURNITURE. This light maps +Z to page X and +X to page Y. */
    const zvsm_vec point = {0.4, 0, 6.125};
    double width = f->cascade.texel * SHADOW_PAGE_TEXELS;
    int32_t x = (int32_t)floor(point.z / width), y = (int32_t)floor(point.x / width);
    CHECK(x == 6 && y == 0);
    const zvsm_page *hall_page = zvsm_lookup(&table, 0, x, y);
    CHECK((hall_page != NULL) == hall_expected);
    return true;
}

static bool fixture_reflection(interior *f, uint64_t *digest)
{
    zrv_camera camera;
    CHECK(fixture_camera(2, -1, &camera));
    CHECK(zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    CHECK(f->result.pass_count == 2 && f->choices[0][MIRROR].pass == 1);
    CHECK(f->choices[0][SECOND_MIRROR].tier == ZRV_FALLBACK_PROBE);
    CHECK(!f->objects[0][HALL_FURNITURE] && f->objects[1][HALL_FURNITURE]);
    CHECK(f->objects[0][BEHIND_MIRROR] && !f->objects[1][BEHIND_MIRROR]);
    CHECK(!f->objects[1][OUTSIDE_DOOR] && f->passes[1].flip_winding);
    CHECK(f->rooms[1][HALL].rect.max_x < f->rooms[1][BATH].rect.max_x);
    CHECK(f->passes[1].camera.eye.z == -2);
    CHECK(near_depth(&f->passes[1].camera, -1) < 0);
    CHECK(near_depth(&f->passes[1].camera, 6) > 0);
    unsigned open_pages, closed_pages;
    CHECK(request_pages(f, &open_pages, true));
    digest_view(f, digest);

    CHECK(zprt_set_portal_open(&f->graph, BATH_DOOR, false) == ZPRT_OK);
    CHECK(zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    CHECK(f->result.pass_count == 2 && !f->rooms[0][HALL].visible && !f->rooms[1][HALL].visible);
    CHECK(!f->objects[0][HALL_FURNITURE] && !f->objects[1][HALL_FURNITURE]);
    CHECK(request_pages(f, &closed_pages, false));
    CHECK(closed_pages > 0 && open_pages > closed_pages);
    digest_view(f, digest);

    CHECK(fixture_camera(2, 1, &camera));
    CHECK(zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    CHECK(!f->objects[0][HALL_FURNITURE]);
    CHECK(zprt_set_portal_open(&f->graph, BATH_DOOR, true) == ZPRT_OK);
    CHECK(zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    CHECK(f->objects[0][HALL_FURNITURE]);
    return true;
}

static bool fixture_continuity(interior *f, uint64_t *digest)
{
    zrv_camera samples[2][2];
    CHECK(fixture_camera(8.02f, -1, &samples[0][0]));
    CHECK(fixture_camera(7.98f, -1, &samples[0][1]));
    CHECK(fixture_camera(7.98f, 1, &samples[1][0]));
    CHECK(fixture_camera(8.02f, 1, &samples[1][1]));
    zrv_continuity metric;
    CHECK(zrv_check_doorway_continuity(&f->scene, LIVING_DOOR, samples, &f->work, f->passes, &metric));
    CHECK(metric.continuous);
    CHECK(f->objects[0][LIVING_FURNITURE] && f->objects[1][LIVING_FURNITURE]);
    CHECK(f->objects[0][LIVING_WALL] && f->objects[1][LIVING_WALL]);

    for (unsigned dir = 0; dir < 2; ++dir) {
        *digest = tally(*digest, metric.room_changes[dir]);
        *digest = tally(*digest, metric.object_changes[dir]);
    }

    CHECK(zrv_solve_view(&f->scene, &samples[0][0], &f->work, &f->result));
    CHECK(f->objects[0][HALL_WALL] && f->objects[0][HALL_FURNITURE]);
    CHECK(zrv_solve_view(&f->scene, &samples[0][1], &f->work, &f->result));
    CHECK(f->objects[0][HALL_WALL] && f->objects[0][HALL_FURNITURE]);
    return true;
}

static bool run_interior(interior *f, uint64_t *digest)
{
    *digest = UINT64_C(14695981039346656037);
    return interior_init(f) && fixture_reflection(f, digest) && fixture_continuity(f, digest);
}
#endif
