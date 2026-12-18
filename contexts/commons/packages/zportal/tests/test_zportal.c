/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Door gating, doorway straddle, loops, validation, and a ray oracle that
 * walks rooms independently of the library's projection code.
 */
#include "zportal/zportal.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

enum { ROOMS = 40, PORTALS = 40 };

static int failures;

static void check(bool ok, const char *what)
{
    if (ok)
        return;
    fprintf(stderr, "FAIL: %s\n", what);
    failures++;
}

typedef struct world {
    zprt_graph g;
    zprt_cell cells[ROOMS];
    zprt_portal portals[PORTALS];
    zprt_room_vis vis[ROOMS];
    uint32_t work[2 * ROOMS];
    zprt_result res;
} world;

typedef struct pose {
    zprt_camera cam;
    zprt_vec3 right, up, fwd;
    float tan_x, tan_y;
} pose;

static void add_room(world *w, float x0, float z0, float x1, float z1)
{
    uint32_t id;
    zprt_aabb b = {{x0, 0, z0}, {x1, 4, z1}};
    check(zprt_add_cell(&w->g, &b, &id) == ZPRT_OK, "add room");
}

/* Door 2 wide, 2.5 high, centred at (x, z); along_x picks the wall. */
static zprt_portal_desc door(uint32_t a, uint32_t b, float x, float z,
                             bool along_x)
{
    float dx = along_x ? 1.0f : 0.0f, dz = along_x ? 0.0f : 1.0f;
    return (zprt_portal_desc){
        .verts = {{x - dx, 0, z - dz}, {x + dx, 0, z + dz},
                  {x + dx, 2.5f, z + dz}, {x - dx, 2.5f, z - dz}},
        .vert_count = 4, .cell_a = a, .cell_b = b, .open = true};
}

static void add_door(world *w, zprt_portal_desc d)
{
    uint32_t id;
    check(zprt_add_portal(&w->g, &d, &id) == ZPRT_OK, "add door");
}

static void reset(world *w)
{
    check(zprt_graph_init(&w->g, w->cells, ROOMS, w->portals, PORTALS) ==
              ZPRT_OK, "init");
}

/* Rooms A, B, C in a line toward -z. */
static void build_line(world *w)
{
    reset(w);
    add_room(w, -5, 0, 5, 10);
    add_room(w, -5, -10, 5, 0);
    add_room(w, -5, -20, 5, -10);
    add_door(w, door(0, 1, 0, 0, true));
    add_door(w, door(1, 2, 0, -10, true));
}

/* 2x2 rooms joined in a ring. */
static void build_loop(world *w)
{
    reset(w);
    add_room(w, -8, -8, 0, 0);
    add_room(w, 0, -8, 8, 0);
    add_room(w, 0, 0, 8, 8);
    add_room(w, -8, 0, 0, 8);
    add_door(w, door(0, 1, 0, -4, false));
    add_door(w, door(1, 2, 4, 0, true));
    add_door(w, door(2, 3, 0, 4, false));
    add_door(w, door(3, 0, -4, 0, true));
}

/* Same ring with the doors pulled to the shared corner. */
static void build_corner_loop(world *w)
{
    build_loop(w);
    w->g.portal_count = 0;
    for (uint32_t i = 0; i < w->g.cell_count; i++)
        w->cells[i].first_portal = UINT32_MAX;
    add_door(w, door(0, 1, 0, -1, false));
    add_door(w, door(1, 2, 1, 0, true));
    add_door(w, door(2, 3, 0, 1, false));
    add_door(w, door(3, 0, -1, 0, true));
}

static pose make_pose(float ex, float ey, float ez, float yaw, float pitch)
{
    pose p = {.tan_x = 1.0f, .tan_y = 0.6f};
    float cy = cosf(yaw), sy = sinf(yaw), cp = cosf(pitch), sp = sinf(pitch);
    p.fwd = (zprt_vec3){sy * cp, sp, -cy * cp};
    p.right = (zprt_vec3){cy, 0, sy};
    p.up = (zprt_vec3){-sy * sp, cp, cy * sp};
    p.cam.eye = (zprt_vec3){ex, ey, ez};
    p.cam.near_margin = 0.1f;
    p.cam.viewport = (zprt_rect){-1, -1, 1, 1};
    const zprt_vec3 axis[3] = {p.right, p.up, p.fwd};
    const float scale[3] = {p.tan_x, p.tan_y, 1.0f};
    const int row[3] = {0, 1, 3};
    for (int i = 0; i < 3; i++) {
        float *m = &p.cam.view_proj[4 * row[i]];
        m[0] = axis[i].x / scale[i];
        m[1] = axis[i].y / scale[i];
        m[2] = axis[i].z / scale[i];
        m[3] = -(m[0] * ex + m[1] * ey + m[2] * ez);
    }
    return p;
}

static zprt_status walk(world *w, const pose *p, uint32_t start,
                        uint32_t depth)
{
    zprt_traversal t = {w->vis, ROOMS, w->work, 2 * ROOMS, depth};
    return zprt_traverse(&w->g, &p->cam, start, &t, &w->res);
}

static bool seen(const world *w, uint32_t a, uint32_t b, uint32_t c)
{
    return w->vis[0].visible == a && w->vis[1].visible == b &&
           w->vis[2].visible == c;
}

static void test_gating(void)
{
    world w;
    build_line(&w);
    pose ahead = make_pose(0, 1.6f, 5, 0, 0);
    check(walk(&w, &ahead, 0, 32) == ZPRT_OK && seen(&w, 1, 1, 1),
          "aligned doors see A B C");
    check(w.vis[2].depth == 2 && !w.res.truncated, "depth of C");
    check(w.vis[2].rect.max_x < w.vis[1].rect.max_x, "rect narrows");
    pose away = make_pose(0, 1.6f, 5, 3.14159f, 0);
    check(walk(&w, &away, 0, 32) == ZPRT_OK && seen(&w, 1, 0, 0),
          "looking away culls B");
    check(zprt_set_portal_open(&w.g, 0, false) == ZPRT_OK, "close");
    check(walk(&w, &ahead, 0, 32) == ZPRT_OK && seen(&w, 1, 0, 0) &&
              w.res.visible_count == 1, "closed door culls B and C");
    check(zprt_set_portal_open(&w.g, 0, true) == ZPRT_OK, "reopen");
    w.portals[1].desc.max_view_dist = 2.0f;
    check(walk(&w, &ahead, 0, 32) == ZPRT_OK && seen(&w, 1, 1, 0),
          "view distance culls C");
    w.portals[1].desc.max_view_dist = 0.0f;
    bool vis = false;
    zprt_aabb crate = {{-0.2f, 1, -16}, {0.2f, 2, -15}};
    zprt_aabb aside = {{4, 0, -19}, {5, 1, -18}};
    check(walk(&w, &ahead, 0, 32) == ZPRT_OK, "walk");
    zprt_aabb_visible(&ahead.cam, &w.vis[2].rect, &crate, &vis);
    check(vis, "object behind doors drawn");
    zprt_aabb_visible(&ahead.cam, &w.vis[2].rect, &aside, &vis);
    check(!vis, "object beside doors culled");
}

static void test_straddle(void)
{
    world w;
    build_line(&w);
    const float z[] = {0.05f, 0.0005f, 0.0f, 0.3f};
    for (int i = 0; i < 4; i++) {
        pose p = make_pose(0.9f, 1.6f, z[i], 0.9f, 0);
        check(walk(&w, &p, 0, 32) == ZPRT_OK && w.vis[1].visible,
              "doorway never culls neighbour");
    }
    /* Just stepped through, room not yet updated: the door is behind. */
    pose past = make_pose(0, 1.6f, -0.05f, 0, 0);
    check(walk(&w, &past, 0, 32) == ZPRT_OK && w.vis[1].visible,
          "door just behind the eye");
    /* In the door plane, looking along the wall: edge-on polygon. */
    pose edge = make_pose(0, 1.6f, 0, 1.5708f, 0);
    check(walk(&w, &edge, 0, 32) == ZPRT_OK && w.vis[1].visible,
          "edge-on doorway");
}

static void test_loop(void)
{
    world w;
    build_loop(&w);
    pose p = make_pose(-7, 1.6f, -7, 2.356f, 0);
    check(walk(&w, &p, 0, 32) == ZPRT_OK && w.res.rounds <= 4 &&
              w.res.portals_tested <= 16 && !w.res.truncated,
          "loop terminates");
    /* Both ways round the corner ring reach room 2. */
    build_corner_loop(&w);
    p = make_pose(-4, 1.6f, -4, 2.356f, 0);
    check(walk(&w, &p, 0, 32) == ZPRT_OK, "corner walk");
    zprt_rect want = {1, 1, -1, -1};
    const uint32_t path[2][2] = {{0, 1}, {3, 2}};
    int ways = 0;
    for (int i = 0; i < 2; i++) {
        zprt_rect r = p.cam.viewport;
        bool vis = true;
        for (int k = 0; k < 2 && vis; k++)
            zprt_project_portal(&p.cam, &w.portals[path[i][k]], &r, &r, &vis);
        if (!vis)
            continue;
        ways++;
        want.min_x = fminf(want.min_x, r.min_x);
        want.min_y = fminf(want.min_y, r.min_y);
        want.max_x = fmaxf(want.max_x, r.max_x);
        want.max_y = fmaxf(want.max_y, r.max_y);
    }
    check(ways == 2 && memcmp(&want, &w.vis[2].rect, sizeof want) == 0,
          "exact union of two ways round");
}

/* A homogeneous matrix times a positive constant is the same camera. */
static void test_scaled_matrix(void)
{
    world w;
    build_line(&w);
    pose p = make_pose(0, 1.6f, 5, 0, 0);
    check(walk(&w, &p, 0, 32) == ZPRT_OK, "unscaled walk");
    zprt_rect want[3] = {w.vis[0].rect, w.vis[1].rect, w.vis[2].rect};
    for (int i = 0; i < 16; i++)
        p.cam.view_proj[i] *= 0x1p-24f;
    check(walk(&w, &p, 0, 32) == ZPRT_OK && seen(&w, 1, 1, 1),
          "scaled matrix sees A B C");
    for (int i = 0; i < 3; i++)
        check(memcmp(&want[i], &w.vis[i].rect, sizeof want[i]) == 0,
              "scaled matrix keeps NDC rect");
    bool vis = false;
    zprt_aabb crate = {{-0.2f, 1, -16}, {0.2f, 2, -15}};
    zprt_aabb behind = {{-0.2f, 1, 8}, {0.2f, 2, 9}};
    zprt_aabb_visible(&p.cam, &w.vis[2].rect, &crate, &vis);
    check(vis, "scaled matrix draws object");
    zprt_aabb_visible(&p.cam, &p.cam.viewport, &behind, &vis);
    check(!vis, "scaled matrix culls object behind eye");
}

static void test_depth_bound(void)
{
    world w;
    reset(&w);
    for (int i = 0; i < ROOMS; i++)
        add_room(&w, -5, (float)(-10 * i - 10), 5, (float)(-10 * i));
    for (uint32_t i = 0; i + 1 < ROOMS; i++)
        add_door(&w, door(i, i + 1, 0, -10.0f * (float)(i + 1), true));
    pose p = make_pose(0, 1.2f, -5, 0, 0);
    check(walk(&w, &p, 0, 32) == ZPRT_OK && w.res.truncated &&
              w.res.visible_count == ROOMS, "bound fails open");
    check(memcmp(&w.vis[ROOMS - 1].rect, &p.cam.viewport,
                 sizeof p.cam.viewport) == 0, "flooded rect");
    for (uint32_t i = 0; i < ROOMS; i++)
        check(w.vis[i].depth == i, "chain depth is doorway count");
    build_line(&w);
    check(walk(&w, &p, 0, 2) == ZPRT_OK && !w.res.truncated,
          "exact depth is not truncation");
}

#include "zprt_oracle.h"

static void test_reject_graph(void)
{
    world w;
    build_line(&w);
    uint32_t id;
    zprt_portal_desc d = door(0, 0, 0, 0, true);
    check(zprt_add_portal(&w.g, &d, &id) == ZPRT_ERR_INDEX, "self portal");
    d = door(0, 9, 0, 0, true);
    check(zprt_add_portal(&w.g, &d, &id) == ZPRT_ERR_INDEX, "bad room");
    d = door(0, 1, 0, 0, true);
    d.vert_count = 2;
    check(zprt_add_portal(&w.g, &d, &id) == ZPRT_ERR_GEOMETRY, "2 verts");
    d.vert_count = 9;
    check(zprt_add_portal(&w.g, &d, &id) == ZPRT_ERR_GEOMETRY, "9 verts");
    d = door(0, 1, 0, 0, true);
    d.verts[2].x = NAN;
    check(zprt_add_portal(&w.g, &d, &id) == ZPRT_ERR_NONFINITE, "NaN vert");
    d = door(0, 1, 0, 0, true);
    d.verts[2].z = 1;
    check(zprt_add_portal(&w.g, &d, &id) == ZPRT_ERR_GEOMETRY, "non-planar");
    d = door(0, 1, 0, 5, false);
    check(zprt_add_portal(&w.g, &d, &id) == ZPRT_ERR_GEOMETRY,
          "rooms not split by plane");
    check(w.g.portal_count == 2, "failures add nothing");
    zprt_aabb bad = {{1, 0, 0}, {0, 1, 1}};
    check(zprt_add_cell(&w.g, &bad, &id) == ZPRT_ERR_GEOMETRY, "bad box");
    check(zprt_set_portal_open(&w.g, 2, true) == ZPRT_ERR_INDEX, "bad door");
    check(zprt_graph_init(&w.g, w.cells, 1, (zprt_portal *)(void *)w.cells,
                          1) == ZPRT_ERR_ALIAS, "aliased storage");
}

static void test_reject_walk(void)
{
    world w;
    build_line(&w);
    pose p = make_pose(0, 1.6f, 5, 0, 0);
    check(walk(&w, &p, 3, 32) == ZPRT_ERR_INDEX, "bad start");
    check(walk(&w, &p, 0, 0) == ZPRT_ERR_CAMERA, "depth 0");
    check(walk(&w, &p, 0, 33) == ZPRT_ERR_CAMERA, "depth 33");
    pose q = p;
    q.cam.view_proj[5] = INFINITY;
    check(walk(&w, &q, 0, 32) == ZPRT_ERR_CAMERA, "inf matrix");
    q = p, q.cam.eye.y = NAN;
    check(walk(&w, &q, 0, 32) == ZPRT_ERR_CAMERA, "NaN eye");
    zprt_traversal t = {w.vis, ROOMS, (uint32_t *)(void *)w.vis, 2 * ROOMS, 8};
    check(zprt_traverse(&w.g, &p.cam, 0, &t, &w.res) == ZPRT_ERR_ALIAS,
          "aliased work list");
    t.work = w.work, t.work_cap = 5;
    check(zprt_traverse(&w.g, &p.cam, 0, &t, &w.res) == ZPRT_ERR_ARG,
          "short work list");
    uint64_t a = 0, b = 1;
    check(walk(&w, &p, 0, 32) == ZPRT_OK, "walk");
    zprt_digest(w.vis, 3, &w.res, &a);
    memset(w.vis, 0xA5, sizeof w.vis);
    check(walk(&w, &p, 0, 32) == ZPRT_OK, "walk again");
    zprt_digest(w.vis, 3, &w.res, &b);
    check(a == b, "digest repeats");
    zprt_set_portal_open(&w.g, 1, false);
    check(walk(&w, &p, 0, 32) == ZPRT_OK, "walk closed");
    zprt_digest(w.vis, 3, &w.res, &b);
    check(a != b, "digest sees the change");
}

int main(void)
{
    test_gating();
    test_straddle();
    test_scaled_matrix();
    test_loop();
    test_depth_bound();
    test_oracle(build_loop, 4.0f);
    test_oracle(build_corner_loop, 1.0f);
    test_reject_graph();
    test_reject_walk();
    printf("test_zportal: %s (%d failures)\n", failures ? "FAIL" : "PASS",
           failures);
    return failures != 0;
}
