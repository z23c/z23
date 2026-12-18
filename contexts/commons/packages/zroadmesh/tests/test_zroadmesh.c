/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"
/* Keep the golden digest assertion active in release test builds. */
#undef NDEBUG
#include <assert.h>

static bool empty_counts(const zrm_output *mesh)
{
    return mesh->vertex_count == 0 && mesh->triangle_count == 0 && mesh->bounds_count == 0 &&
        mesh->lane_count == 0 && mesh->waypoint_count == 0 && mesh->nav_count == 0 &&
        mesh->span_count == 0 && mesh->portal_count == 0;
}

static bool four_arms_and_capacity(void)
{
    static const zs_vec points[][2] = {
        {{10, 4, 40}, {26, 4, 40}}, {{62, 4, 40}, {46, 4, 40}},
        {{36, 4, 66}, {36, 4, 50}}, {{36, 4, 14}, {36, 4, 30}},
    };
    zrm_segment_desc roads[ZRM_COUNT(points)];
    for (uint32_t i = 0; i < ZRM_COUNT(points); ++i)
        roads[i] = fixture_road((zs_curve){.points = points[i], .count = 2}, i, 4, 16000, 17);
    zrm_intersection_desc junction = {
        .center = {36, 4, 40}, .node = 4,
        .arms = {{0, true}, {1, true}, {2, true}, {3, true}},
        .arm_count = 4, .fillet = 0.25, .crosswalk_width = 2,
    };
    zrm_output mesh = fixture_mesh();
    if (!zrm_generate_road(roads, ZRM_COUNT(roads), &junction, 1, NULL, &mesh))
        return false;
    if (mesh.lane_count != 20 || !check_faces(&mesh)) return false;
    for (size_t i = 0; i < mesh.lane_count; ++i)
        if (!lane_joins(&mesh, &mesh.lanes[i])) return false;
    mesh.triangle_cap = 1;
    return !zrm_generate_road(roads, ZRM_COUNT(roads), &junction, 1, NULL, &mesh) &&
        empty_counts(&mesh);
}

static bool lane_chords_follow_surface(void)
{
    static const zs_vec points[] = {
        {15, 4, 74}, {25, 4, 72}, {36, 4, 66}, {36, 4, 58}, {36, 4, 50},
    };
    zs_curve curve = {.points = points, .count = ZRM_COUNT(points), .kind = ZS_CLAMPED};
    zrm_segment_desc road = fixture_road(curve, 0, 1, 36000, 13);
    road.station_step = 5;
    road.roll_start = 0.24;
    road.roll_end = -0.11;
    zrm_output mesh = fixture_mesh();
    if (!zrm_generate_road(&road, 1, NULL, 0, NULL, &mesh) || mesh.lane_count != 2)
        return false;
    for (size_t i = 0; i < mesh.lane_count; ++i) {
        const zrm_lane *lane = &mesh.lanes[i];
        for (size_t j = 1; j < lane->count; ++j) {
            zs_vec a = mesh.waypoints[lane->first + j - 1].position;
            zs_vec b = mesh.waypoints[lane->first + j].position;
            zrm_surface surface;
            if (!zrm_sample_surface(&mesh, (a.x + b.x) / 2, (a.z + b.z) / 2, &surface))
                return false;
            if (surface.lane_id != i || fabs(surface.height - (a.y + b.y) / 2) > 1e-8)
                return false;
        }
    }
    return true;
}

static bool grade_following(void)
{
    double heights[] = {4.5, 4.5, 4.5, 4.5, 4.5, 4.5, 4.5, 4.5, 4.5};
    ztr_grid terrain = {heights, ZRM_COUNT(heights), 3, 10};
    static const zs_vec points[] = {{4, 4, 10}, {16, 4, 10}};
    zrm_segment_desc road = fixture_road((zs_curve){.points = points, .count = 2}, 0, 1, 12000, 17);
    road.terrain_follow = 1;
    zrm_output mesh = fixture_mesh();
    zrm_surface surface;
    if (!zrm_generate_road(&road, 1, NULL, 0, &terrain, &mesh) ||
        !zrm_sample_surface(&mesh, 10, 11, &surface) ||
        surface.structure != ZRM_GRADE || fabs(surface.height - 4.25) > 1e-9)
        return false;
    for (size_t i = 0; i < mesh.triangle_count; ++i) {
        const zrm_triangle *t = &mesh.triangles[i];
        if (t->kind == ZRM_EMBANKMENT && mesh.vertices[t->index[1]].position.y == 4.5)
            return true;
    }
    return false;
}

int main(void)
{
    uint64_t digest;
    const char *error = run_fixture(&digest);
    if (error) {
        fprintf(stderr, "road mesh fixture failed: %s\n", error);
        return 1;
    }
    assert(digest == ZRM_GOLDEN_DIGEST);
    if (!four_arms_and_capacity()) {
        fputs("four-arm road mesh or capacity check failed\n", stderr);
        return 1;
    }
    if (!grade_following()) {
        fputs("grade following or embankment check failed\n", stderr);
        return 1;
    }
    if (!lane_chords_follow_surface()) {
        fputs("banked lane chord leaves collision surface\n", stderr);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
