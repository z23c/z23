/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "interior_fixture.h"
#include "../src/view_internal.h"

#include <inttypes.h>
#include <math.h>
#include <string.h>

static double clip_near(const zref_matrix *p, double x, double z)
{
    return (p->m[2][0] + p->m[3][0]) * x + (p->m[2][2] + p->m[3][2]) * z +
           p->m[2][3] + p->m[3][3];
}

static bool oblique_cases(void)
{
    zrv_camera cam;
    CHECK(fixture_camera(2, -1, &cam));
    zref_matrix p, clipped;
    for (unsigned c = 0; c < 4; ++c)
        for (unsigned r = 0; r < 4; ++r)
            p.m[r][c] = cam.matrices.proj[c * 4 + r];

    zref_plane plane = {{0.25, 0, -1}, -2};
    CHECK(zrv_oblique_clip(&p, plane, &clipped));
    CHECK(clip_near(&clipped, 1, -1) < 0);
    CHECK(fabs(clip_near(&clipped, 1, -1.75)) < 1e-12);
    CHECK(clip_near(&clipped, 1, -3) > 0);
    for (unsigned row = 0; row < 4; ++row)
        if (row != 2)
            CHECK(memcmp(p.m[row], clipped.m[row], sizeof(p.m[row])) == 0);
    CHECK(zrv_oblique_clip(&p, plane, &p));
    CHECK(!zrv_oblique_clip(&p, (zref_plane){{0, 0, 0}, -2}, &clipped));
    CHECK(!zrv_oblique_clip(&p, (zref_plane){{1, NAN, -1}, -2}, &clipped));
    return true;
}

static bool recursion_cases(interior *f)
{
    zrv_camera camera;
    CHECK(fixture_camera(2, -1, &camera));
    f->mirrors[SECOND_MIRROR] = (zrv_reflector){
        .quad = {{-0.7f, -0.4f, 3.25f}, {0.7f, -0.4f, 3.25f},
                 {0.7f, 0.4f, 3.25f}, {-0.7f, 0.4f, 3.25f}},
        .plane = {{0, 0, -1}, 3.25}, .room = BATH, .planar_max_roughness = 0.5f
    };
    f->result.reflection_budget = 3;
    CHECK(zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    CHECK(f->result.pass_count == 2 && f->choices[1][SECOND_MIRROR].tier == ZRV_FALLBACK_PROBE);
    f->result.reflection_depth = 2;
    CHECK(zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    CHECK(f->result.pass_count == 3 && f->choices[1][SECOND_MIRROR].pass == 2);
    CHECK(!f->passes[2].flip_winding && f->passes[2].camera.eye.z == 8.5f);
    CHECK(f->choices[2][MIRROR].tier == ZRV_FALLBACK_PROBE);

    f->result.pass_capacity = 2;
    CHECK(zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    CHECK(f->result.pass_count == f->result.pass_capacity);
    CHECK(f->choices[0][MIRROR].tier == ZRV_REFLECTOR_PLANAR);
    CHECK(f->choices[1][SECOND_MIRROR].tier == ZRV_FALLBACK_PROBE);
    CHECK(f->choices[1][SECOND_MIRROR].pass == UINT32_MAX);
    return true;
}

static bool portal_limit_cases(interior *f)
{
    zrv_camera camera;
    CHECK(fixture_camera(9, -1, &camera));
    f->work.portal_depth = 2;
    CHECK(zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    CHECK(!f->passes[0].portal_limit_hit);
    CHECK(f->rooms[0][BATH].visible && f->rooms[0][BATH].depth == 2);
    CHECK(f->choices[0][MIRROR].tier == ZRV_REFLECTOR_PLANAR);

    f->work.portal_depth = 1;
    CHECK(zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    CHECK(f->passes[0].portal_limit_hit);
    CHECK(f->rooms[0][LIVING].visible && f->rooms[0][HALL].visible);
    CHECK(!f->rooms[0][BATH].visible);
    CHECK(f->result.pass_count == 1);
    CHECK(f->choices[0][MIRROR].tier == ZRV_REFLECTOR_HIDDEN);
    CHECK(f->choices[0][MIRROR].pass == UINT32_MAX);
    return true;
}

static bool shadow_begin_cases(interior *f)
{
    zrv_shadow shadow = f->shadow;
    f->pages[0] = true;
    shadow.capacity--;
    CHECK(!zrv_shadow_begin(&shadow));
    shadow = f->shadow;
    shadow.side = 0;
    CHECK(!zrv_shadow_begin(&shadow));
    shadow = f->shadow;
    shadow.levels = 33;
    CHECK(!zrv_shadow_begin(&shadow));
    shadow = f->shadow;
    shadow.requests = NULL;
    CHECK(!zrv_shadow_begin(&shadow));
    shadow = f->shadow;
    shadow.cascades = NULL;
    CHECK(!zrv_shadow_begin(&shadow));

    zvsm_cascade cascade = f->cascade;
    shadow.cascades = &cascade;
    cascade.x = INT32_MAX;
    CHECK(!zrv_shadow_begin(&shadow));
    cascade = f->cascade;
    cascade.texel = 0;
    CHECK(!zrv_shadow_begin(&shadow));
    cascade = f->cascade;
    cascade.matrix[3][0] = 1;
    CHECK(!zrv_shadow_begin(&shadow));
    CHECK(f->pages[0]);
    CHECK(zrv_shadow_begin(&f->shadow));
    CHECK(!f->pages[0]);
    return true;
}

static bool fallback_cases(interior *f)
{
    zrv_camera camera;
    CHECK(fixture_camera(2, -1, &camera));
    f->mirrors[SECOND_MIRROR] = f->mirrors[MIRROR];
    f->mirrors[SECOND_MIRROR].plane.n.z = -1;
    f->result.allow_ssr = true;
    f->mirrors[MIRROR].roughness = 0.8f;
    CHECK(zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    CHECK(f->result.pass_count == 1 && f->choices[0][MIRROR].tier == ZRV_FALLBACK_SSR);
    CHECK(f->choices[0][SECOND_MIRROR].tier == ZRV_FALLBACK_PROBE);

    f->mirrors[MIRROR].roughness = NAN;
    CHECK(!zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    f->mirrors[MIRROR].roughness = 0;
    f->mirrors[MIRROR].quad[1] = f->mirrors[MIRROR].quad[0];
    CHECK(!zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    return true;
}

static bool discontinuity_cases(interior *f)
{
    zrv_camera samples[2][2];
    CHECK(fixture_camera(11, -1, &samples[0][0]));
    CHECK(fixture_camera(7, -1, &samples[0][1]));
    CHECK(fixture_camera(7.98f, 1, &samples[1][0]));
    CHECK(fixture_camera(8.02f, 1, &samples[1][1]));
    zrv_continuity metric;
    CHECK(zrv_check_doorway_continuity(&f->scene, LIVING_DOOR, samples, &f->work, f->passes, &metric));
    CHECK(!metric.continuous);
    CHECK(metric.room_changes[0] == 1 && metric.object_changes[0] == 1);
    CHECK(metric.room_changes[1] == 0 && metric.object_changes[1] == 0);

    CHECK(fixture_camera(8.02f, -1, &samples[0][0]));
    CHECK(fixture_camera(7.98f, -1, &samples[0][1]));
    CHECK(fixture_camera(5, 1, &samples[1][0]));
    CHECK(fixture_camera(9, 1, &samples[1][1]));
    CHECK(zrv_check_doorway_continuity(&f->scene, LIVING_DOOR, samples, &f->work, f->passes, &metric));
    CHECK(!metric.continuous);
    CHECK(metric.room_changes[0] == 0 && metric.object_changes[0] == 0);
    CHECK(metric.room_changes[1] == 1 && metric.object_changes[1] == 2);
    CHECK(zprt_set_portal_open(&f->graph, LIVING_DOOR, false) == ZPRT_OK);
    CHECK(!zrv_check_doorway_continuity(&f->scene, LIVING_DOOR, samples, &f->work, f->passes, &metric));
    return true;
}

static bool invalid_camera_cases(interior *f)
{
    zrv_camera camera;
    CHECK(fixture_camera(9, -1, &camera));
    camera.matrices.proj[0] = 0;
    CHECK(!zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    CHECK(fixture_camera(9, -1, &camera));
    camera.matrices.view[0] = NAN;
    CHECK(!zrv_solve_view(&f->scene, &camera, &f->work, &f->result));
    return true;
}

static bool doorway_edges(interior *f)
{
    /* Rebuild this small graph with collinear consecutive edge points. */
    CHECK(zprt_graph_init(&f->graph, f->cells, ROOM_COUNT, f->portals, DOOR_COUNT) == ZPRT_OK);
    for (uint32_t i = 0; i < ROOM_COUNT; ++i) {
        float z = 4.0f * (ROOM_COUNT - 1 - i);
        zprt_aabb box = {{-4, -2, z}, {4, 2, z + 4}};
        uint32_t id;
        CHECK(zprt_add_cell(&f->graph, &box, &id) == ZPRT_OK && id == i);
    }
    zprt_portal_desc door = {
        .verts = {{-1, -1, 8}, {0, -1, 8}, {1, -1, 8}, {1, 1, 8}, {-1, 1, 8}},
        .vert_count = 3, .cell_a = LIVING, .cell_b = HALL, .open = true
    };
    uint32_t id;
    CHECK(zprt_add_portal(&f->graph, &door, &id) == ZPRT_ERR_GEOMETRY);
    door.vert_count = 5;
    CHECK(zprt_add_portal(&f->graph, &door, &id) == ZPRT_OK);
    zrv_camera samples[2][2];
    CHECK(fixture_camera(8.02f, -1, &samples[0][0]));
    CHECK(fixture_camera(7.98f, -1, &samples[0][1]));
    CHECK(fixture_camera(7.98f, 1, &samples[1][0]));
    CHECK(fixture_camera(8.02f, 1, &samples[1][1]));
    f->work.portal_depth = 1;
    zrv_continuity metric;
    CHECK(zrv_check_doorway_continuity(&f->scene, id, samples, &f->work, f->passes, &metric));
    CHECK(metric.continuous);
    samples[0][0].eye.x = samples[0][1].eye.x = 2;
    samples[0][0].matrices.view[12] = samples[0][1].matrices.view[12] = -2;
    CHECK(!zrv_check_doorway_continuity(&f->scene, id, samples, &f->work, f->passes, &metric));
    return true;
}

static bool test_cases(uint64_t *digest)
{
    interior fixture;
    CHECK(run_interior(&fixture, digest));
    CHECK(*digest == UINT64_C(0xcf9f5b6bc8196c17));
    CHECK(oblique_cases());
    CHECK(interior_init(&fixture) && discontinuity_cases(&fixture));
    CHECK(interior_init(&fixture) && invalid_camera_cases(&fixture));
    CHECK(interior_init(&fixture) && recursion_cases(&fixture));
    CHECK(interior_init(&fixture) && doorway_edges(&fixture));
    CHECK(interior_init(&fixture) && fallback_cases(&fixture));
    CHECK(interior_init(&fixture) && portal_limit_cases(&fixture));
    CHECK(interior_init(&fixture) && shadow_begin_cases(&fixture));
    return true;
}

int main(void)
{
    uint64_t digest;
    if (!test_cases(&digest))
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
