/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifdef __clang__
#pragma STDC FP_CONTRACT OFF
#endif
#include "zdoor/zdoor.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static zdoor_registry reg;
static zprt_graph graph;
static zprt_cell cells[2];
static zprt_portal portals[4];
static znvm_mesh mesh;
static znvm_search search;
static znvm_route route;
static zpers_slot slot;
static int g_fail;

static void expect(int cond, const char *msg)
{
    if (cond)
        return;
    fprintf(stderr, "fail %s\n", msg);
    g_fail = 1;
}

static zdoor_span span_of(uint32_t key, uint32_t portal, float travel)
{
    zdoor_span s;
    memset(&s, 0, sizeof s);
    s.width = 1.f;
    s.height = 2.f;
    s.thick = 0.2f;
    s.max_travel = travel;
    s.spring = 80.f;
    s.damper = 16.f;
    s.latch = 0.05f;
    s.pass_u = 0.75f;
    s.near_m = 0.4f;
    s.hold_s = 0.2f;
    s.closed_db = 32.f;
    s.key_id = key;
    s.portal_id = portal;
    return s;
}

static zdoor_pose pose_at(float hinge_x)
{
    zdoor_pose p;
    memset(&p, 0, sizeof p);
    p.hinge = (struct zcol_vec3){hinge_x, 0.f, 0.f};
    p.axis = (struct zcol_vec3){0.f, 1.f, 0.f};
    p.closed = (struct zcol_vec3){1.f, 0.f, 0.f};
    p.slide = (struct zcol_vec3){1.f, 0.f, 0.f};
    return p;
}

static struct zcol_aabb body_at(float hinge_x)
{
    struct zcol_aabb a;
    a.min = (struct zcol_vec3){hinge_x + 0.2f, 0.2f, -0.3f};
    a.max = (struct zcol_vec3){hinge_x + 0.8f, 1.6f, 0.3f};
    return a;
}

static int ray_hit(uint32_t id, float x)
{
    struct zcol_vec3 origin = {x, 1.f, -1.f};
    struct zcol_vec3 delta = {0.f, 0.f, 2.f};
    int hit = 0;
    if (zdoor_blocks_ray(&reg, id, origin, delta, &hit) != ZDOOR_OK)
        return -1;
    return hit;
}

static int cap_hit(uint32_t id, float x)
{
    struct zcol_capsule cap;
    struct zcol_vec3 delta = {0.f, 0.f, 0.25f};
    int hit = 0;
    cap.a = (struct zcol_vec3){x, 0.4f, 0.f};
    cap.b = (struct zcol_vec3){x, 1.6f, 0.f};
    cap.radius = 0.05f;
    if (zdoor_blocks_capsule(&reg, id, cap, delta, &hit) != ZDOOR_OK)
        return -1;
    return hit;
}

static int nav_stat(uint32_t id)
{
    znvm_vec start = {8.0, 16.0 * (double)id + 8.0};
    znvm_vec goal = {24.0, 16.0 * (double)id + 8.0};
    return (int)znvm_path(&mesh, start, goal, &search, &route);
}

static void add_portal(float hinge_x)
{
    zprt_portal_desc desc;
    uint32_t id = 0;
    memset(&desc, 0, sizeof desc);
    desc.vert_count = 4;
    desc.cell_a = 0;
    desc.cell_b = 1;
    desc.verts[0] = (zprt_vec3){hinge_x, 0.f, 0.f};
    desc.verts[1] = (zprt_vec3){hinge_x + 1.f, 0.f, 0.f};
    desc.verts[2] = (zprt_vec3){hinge_x + 1.f, 2.f, 0.f};
    desc.verts[3] = (zprt_vec3){hinge_x, 2.f, 0.f};
    expect(zprt_add_portal(&graph, &desc, &id) == ZPRT_OK, "portal");
}

static int reach(uint32_t id, float goal)
{
    int i;
    for (i = 0; i < 48; ++i) {
        zdoor_view view;
        zdoor_step(&reg, 0.05f);
        if (zdoor_read(&reg, id, &view) != ZDOOR_OK)
            return 0;
        if (view.open_u == goal)
            return 1;
    }
    return 0;
}

static void boot(void)
{
    zprt_aabb room_a = {{-1.f, 0.f, 0.f}, {40.f, 4.f, 4.f}};
    zprt_aabb room_b = {{-1.f, 0.f, -4.f}, {40.f, 4.f, 0.f}};
    uint32_t cell = 0;
    float hinges[4] = {0.f, 10.f, 20.f, 30.f};
    int i;
    memset(&mesh, 0, sizeof mesh);
    memset(&search, 0, sizeof search);
    memset(&route, 0, sizeof route);
    memset(&slot, 0, sizeof slot);
    memset(&cells, 0, sizeof cells);
    memset(&portals, 0, sizeof portals);
    expect(zdoor_init(&reg) == ZDOOR_OK, "init");
    expect(zprt_graph_init(&graph, cells, 2, portals, 4) == ZPRT_OK, "graph");
    expect(zprt_add_cell(&graph, &room_a, &cell) == ZPRT_OK, "cella");
    expect(zprt_add_cell(&graph, &room_b, &cell) == ZPRT_OK, "cellb");
    for (i = 0; i < 4; ++i)
        add_portal(hinges[i]);
    expect(zdoor_bind(&reg, &graph, &mesh, &search, &route, &slot) == ZDOOR_OK, "bind");
}

static void register_doors(void)
{
    zdoor_span front = span_of(0xA11u, 0, 1.5707963f);
    zdoor_span slide = span_of(0, 1, 1.f);
    zdoor_span lobby = span_of(0, 2, 1.f);
    zdoor_span twin = span_of(0, 3, 1.5707963f);
    zdoor_pose a = pose_at(0.f);
    zdoor_pose b = pose_at(10.f);
    zdoor_pose c = pose_at(20.f);
    zdoor_pose d = pose_at(30.f);
    uint32_t id = 99;
    expect(zdoor_register(&reg, ZDOOR_HINGED, ZDOOR_LOCKED, &front, &a, &id) == ZDOOR_OK, "front");
    expect(id == 0, "id0");
    expect(zdoor_register(&reg, ZDOOR_SLIDING, ZDOOR_UNLOCKED, &slide, &b, &id) == ZDOOR_OK, "slide");
    expect(zdoor_register(&reg, ZDOOR_AUTOMATIC, ZDOOR_UNLOCKED, &lobby, &c, &id) == ZDOOR_OK, "auto");
    expect(zdoor_register(&reg, ZDOOR_DOUBLE_HINGED, ZDOOR_UNLOCKED, &twin, &d, &id) == ZDOOR_OK, "twin");
    expect(id == 3, "id3");
}

static void expect_shut(uint32_t id, float x)
{
    zdoor_view view;
    expect(zdoor_read(&reg, id, &view) == ZDOOR_OK, "view");
    expect(view.open_u == 0.f, "u0");
    expect(view.blocks == 1, "block");
    expect(view.portal_open == 0, "portal");
    expect(portals[id].desc.open == false, "aperture");
    expect(view.occlusion_db > 0.f && view.occlusion_db < 32.f, "db");
    expect(view.nav_passable == 0, "nav");
    expect(view.nav_cost == 64.f, "cost");
    expect(view.light_transmittance == 0.f, "light");
    expect(nav_stat(id) == ZNVM_ERR_NO_PATH, "nopath");
    expect(ray_hit(id, x) == 1, "ray");
    expect(cap_hit(id, x) == 1, "capsule");
}

static void expect_open(uint32_t id, float x)
{
    zdoor_view view;
    expect(zdoor_read(&reg, id, &view) == ZDOOR_OK, "oview");
    expect(view.open_u == 1.f, "u1");
    expect(view.blocks == 0, "clear");
    expect(view.portal_open == 1, "popen");
    expect(portals[id].desc.open == true, "visible");
    expect(view.occlusion_db == 0.f, "db0");
    expect(view.nav_passable == 1, "walk");
    expect(view.nav_cost == 1.f, "cheap");
    expect(view.light_transmittance == 1.f, "glow");
    expect(view.light_invalidate == 1, "dirty-light");
    expect(nav_stat(id) == ZNVM_OK, "path");
    expect(ray_hit(id, x) == 0, "raymiss");
    expect(cap_hit(id, x) == 0, "capmiss");
}

static void check_front(void)
{
    expect(zdoor_command(&reg, 0, ZDOOR_OPEN, 0) == ZDOOR_ERR_DENIED, "deny");
    expect(zdoor_command(&reg, 0, ZDOOR_UNLOCK, 1u) == ZDOOR_ERR_DENIED, "badkey");
    expect(zdoor_command(&reg, 0, ZDOOR_UNLOCK, 0xA11u) == ZDOOR_OK, "key");
    expect(zdoor_command(&reg, 0, ZDOOR_OPEN, 0) == ZDOOR_OK, "open");
    expect(reach(0, 1.f), "swing");
    expect((reg.dirty & ZDOOR_DIRTY_ALL) == ZDOOR_DIRTY_ALL, "coupled");
    expect_open(0, 0.5f);
}

static void check_pinch(void)
{
    zdoor_view view;
    expect(zdoor_command(&reg, 1, ZDOOR_OPEN, 0) == ZDOOR_OK, "sopen");
    expect(reach(1, 1.f), "sslide");
    expect_open(1, 10.5f);
    expect(zdoor_push_actor(&reg, body_at(10.f)) == ZDOOR_OK, "body");
    expect(zdoor_command(&reg, 1, ZDOOR_CLOSE, 0) == ZDOOR_OK, "sclose");
    zdoor_step(&reg, 0.05f);
    expect(zdoor_read(&reg, 1, &view) == ZDOOR_OK, "holdview");
    expect(view.open_u == 1.f, "held");
    zdoor_step(&reg, 0.05f);
    expect(zdoor_read(&reg, 1, &view) == ZDOOR_OK, "freeview");
    expect(view.open_u < 1.f, "released");
    expect(reach(1, 0.f), "sdown");
}

static int auto_open(void)
{
    int i;
    for (i = 0; i < 48; ++i) {
        zdoor_view view;
        if (zdoor_push_actor(&reg, body_at(20.f)) != ZDOOR_OK)
            return 0;
        zdoor_step(&reg, 0.05f);
        if (zdoor_read(&reg, 2, &view) == ZDOOR_OK && view.open_u == 1.f)
            return 1;
    }
    return 0;
}

static void check_lobby(void)
{
    expect(auto_open(), "lobby");
    expect_open(2, 20.5f);
    expect(reach(2, 0.f), "hold-close");
    expect_shut(2, 20.5f);
}

static int same_state(zdoor_view a, zdoor_view b)
{
    if (a.open_u != b.open_u || a.target_u != b.target_u || a.health != b.health)
        return 0;
    if (a.lock != b.lock || a.blocks != b.blocks || a.portal_open != b.portal_open)
        return 0;
    if (a.nav_passable != b.nav_passable || a.occlusion_db != b.occlusion_db)
        return 0;
    if (a.light_transmittance != b.light_transmittance || a.nav_cost != b.nav_cost)
        return 0;
    return a.record_sum == b.record_sum && a.light_invalidate == b.light_invalidate;
}

static void check_roundtrip(zdoor_view want, const uint8_t *blob, size_t n)
{
    zdoor_registry fresh;
    zdoor_span spec = span_of(0xA11u, 0, 1.5707963f);
    zdoor_pose pose = pose_at(0.f);
    zdoor_view view;
    uint32_t id = 9;
    uint8_t again[ZDOOR_BLOB];
    size_t m;
    zpers_snapshot snap;
    zdoor_init(&fresh);
    expect(zdoor_register(&fresh, ZDOOR_HINGED, ZDOOR_LOCKED, &spec, &pose, &id) == ZDOOR_OK,
           "fresh");
    expect(zdoor_load(&fresh, id, blob, n) == ZDOOR_OK, "fresh-load");
    expect(zdoor_read(&fresh, id, &view) == ZDOOR_OK, "fresh-view");
    expect(same_state(view, want), "fresh-match");
    m = zdoor_save(&fresh, id, again, sizeof again);
    expect(m == n, "fresh-len");
    expect(m > 0 && memcmp(again, blob, n) == 0, "fresh-bytes");
    expect(zpers_load(&slot, &snap) == true, "slot");
    expect(snap.schema_version == ZDOOR_SCHEMA, "schema");
    expect(snap.record.count == 10, "record");
}

static void check_persist(void)
{
    uint8_t blob[ZDOOR_BLOB];
    uint8_t bad[ZDOOR_BLOB];
    zdoor_view want, view;
    size_t n;
    expect(zdoor_read(&reg, 0, &want) == ZDOOR_OK, "snap");
    n = zdoor_save(&reg, 0, blob, sizeof blob);
    expect(n > 16, "save");
    expect(zdoor_command(&reg, 0, ZDOOR_CLOSE, 0) == ZDOOR_OK, "disturb");
    zdoor_step(&reg, 0.05f);
    expect(zdoor_read(&reg, 0, &view) == ZDOOR_OK, "mid");
    expect(view.open_u < 1.f, "moved");
    expect(zdoor_load(&reg, 0, blob, n) == ZDOOR_OK, "restore");
    expect(zdoor_read(&reg, 0, &view) == ZDOOR_OK, "restored");
    expect(same_state(view, want), "inplace");
    memcpy(bad, blob, n);
    bad[n - 1] ^= 0x5au;
    expect(zdoor_load(&reg, 0, bad, n) != ZDOOR_OK, "corrupt");
    expect(zdoor_read(&reg, 0, &view) == ZDOOR_OK, "stable");
    expect(same_state(view, want), "untouched");
    check_roundtrip(want, blob, n);
}

static void check_bounds(void)
{
    uint8_t tiny[4] = {0};
    struct zcol_vec3 origin = {0.f, 0.f, 0.f};
    struct zcol_vec3 delta = {0.f, 0.f, 1.f};
    struct zcol_aabb bad;
    expect(zdoor_command(&reg, 99, ZDOOR_OPEN, 0) == ZDOOR_ERR_ID, "bad-id");
    expect(zdoor_save(&reg, 0, tiny, sizeof tiny) == 0, "tiny");
    expect(zdoor_load(&reg, 0, tiny, 0) == ZDOOR_ERR_BUFFER, "empty");
    expect(zdoor_load(0, 0, tiny, sizeof tiny) == ZDOOR_ERR_ARG, "null");
    expect(zdoor_blocks_ray(&reg, 0, origin, delta, 0) == ZDOOR_ERR_ARG, "nohit");
    expect(zdoor_step(0, 0.05f) == ZDOOR_ERR_ARG, "nostep");
    bad.min = (struct zcol_vec3){1.f, 0.f, 0.f};
    bad.max = (struct zcol_vec3){0.f, 1.f, 1.f};
    expect(zdoor_push_actor(&reg, bad) == ZDOOR_ERR_ARG, "aabb");
}

static void check_damage(void)
{
    zdoor_registry side;
    zdoor_span spec = span_of(0, 0, 1.5707963f);
    zdoor_pose pose = pose_at(0.f);
    zdoor_view view;
    uint32_t id = 0;
    zdoor_init(&side);
    expect(zdoor_register(&side, ZDOOR_HINGED, ZDOOR_UNLOCKED, &spec, &pose, &id) == ZDOOR_OK,
           "side");
    expect(zdoor_damage(&side, id, 0.6f) == ZDOOR_OK, "chip");
    expect(zdoor_read(&side, id, &view) == ZDOOR_OK, "jamview");
    expect(view.lock == ZDOOR_JAMMED, "jammed");
    expect(zdoor_command(&side, id, ZDOOR_CLOSE, 0) == ZDOOR_ERR_DENIED, "jamclose");
    expect(zdoor_damage(&side, id, 0.6f) == ZDOOR_OK, "smash");
    expect(zdoor_read(&side, id, &view) == ZDOOR_OK, "breakview");
    expect(view.lock == ZDOOR_BROKEN, "broken");
    expect(view.health == 0.f, "health");
}

int main(void)
{
    boot();
    register_doors();
    expect_shut(0, 0.5f);
    expect_shut(3, 30.25f);
    {
        zdoor_view view;
        expect(zdoor_read(&reg, 0, &view) == ZDOOR_OK, "front-read");
        expect(view.light_invalidate == 0, "lamp");
    }
    check_front();
    check_pinch();
    check_lobby();
    expect(zdoor_command(&reg, 3, ZDOOR_OPEN, 0) == ZDOOR_OK, "twin-open");
    expect(reach(3, 1.f), "twin-swing");
    expect_open(3, 30.25f);
    check_persist();
    check_bounds();
    check_damage();
    if (g_fail)
        return 1;
    printf("%016" PRIx64 "\n", zdoor_digest(&reg));
    return 0;
}
