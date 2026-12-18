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
    zdoor_span s = {1.f, 2.f, 0.2f, travel, 80.f, 16.f, 0.05f,
                    0.75f, 0.4f, 0.2f, 32.f, key, portal};
    return s;
}
static zdoor_pose pose_at(float x)
{
    zdoor_pose p = {{x, 0.f, 0.f}, {0.f, 1.f, 0.f}, {1.f, 0.f, 0.f}, {1.f, 0.f, 0.f}};
    return p;
}
static struct zcol_aabb body_at(float x)
{
    struct zcol_aabb a = {{x + 0.2f, 0.2f, -0.3f}, {x + 0.8f, 1.6f, 0.3f}};
    return a;
}
static int ray_hit(uint32_t id, float x)
{
    struct zcol_vec3 origin = {x, 1.f, -1.f}, delta = {0.f, 0.f, 2.f};
    int hit = 0;
    return zdoor_blocks_ray(&reg, id, origin, delta, &hit) == ZDOOR_OK ? hit : -1;
}
static int cap_hit(uint32_t id, float x)
{
    struct zcol_capsule cap = {{x, 0.4f, 0.f}, {x, 1.6f, 0.f}, 0.05f};
    struct zcol_vec3 delta = {0.f, 0.f, 0.25f};
    int hit = 0;
    return zdoor_blocks_capsule(&reg, id, cap, delta, &hit) == ZDOOR_OK ? hit : -1;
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
    expect(zdoor_init(&reg) == ZDOOR_OK && zprt_graph_init(&graph, cells, 2, portals, 4) == ZPRT_OK, "init");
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
    expect(zdoor_register(&reg, ZDOOR_HINGED, ZDOOR_LOCKED, &front, &a, &id) == ZDOOR_OK && id == 0, "front");
    expect(zdoor_register(&reg, ZDOOR_SLIDING, ZDOOR_UNLOCKED, &slide, &b, &id) == ZDOOR_OK, "slide");
    expect(zdoor_register(&reg, ZDOOR_AUTOMATIC, ZDOOR_UNLOCKED, &lobby, &c, &id) == ZDOOR_OK, "auto");
    expect(zdoor_register(&reg, ZDOOR_DOUBLE_HINGED, ZDOOR_UNLOCKED, &twin, &d, &id) == ZDOOR_OK && id == 3, "twin");
}
static void expect_shut(uint32_t id, float x)
{
    zdoor_view v;
    expect(zdoor_read(&reg, id, &v) == ZDOOR_OK && v.open_u == 0.f, "u0");
    expect(v.blocks == 1 && v.portal_open == 0 && portals[id].desc.open == false, "block");
    expect(v.occlusion_db > 0.f && v.occlusion_db < 32.f && v.light_transmittance == 0.f, "db");
    expect(v.nav_passable == 0 && v.nav_cost == 64.f && nav_stat(id) == ZNVM_ERR_NO_PATH, "nav");
    expect(ray_hit(id, x) == 1 && cap_hit(id, x) == 1, "hit");
}
static void expect_open(uint32_t id, float x)
{
    zdoor_view v;
    expect(zdoor_read(&reg, id, &v) == ZDOOR_OK && v.open_u == 1.f, "u1");
    expect(v.blocks == 0 && v.portal_open == 1 && portals[id].desc.open == true, "clear");
    expect(v.occlusion_db == 0.f && v.light_transmittance == 1.f && v.light_invalidate == 1, "glow");
    expect(v.nav_passable == 1 && v.nav_cost == 1.f && nav_stat(id) == ZNVM_OK, "walk");
    expect(ray_hit(id, x) == 0 && cap_hit(id, x) == 0, "miss");
}
static void check_front(void)
{
    expect(zdoor_command(&reg, 0, ZDOOR_OPEN, 0) == ZDOOR_ERR_DENIED, "deny");
    expect(zdoor_command(&reg, 0, ZDOOR_UNLOCK, 1u) == ZDOOR_ERR_DENIED, "badkey");
    expect(zdoor_command(&reg, 0, ZDOOR_UNLOCK, 0xA11u) == ZDOOR_OK, "key");
    expect(zdoor_command(&reg, 0, ZDOOR_OPEN, 0) == ZDOOR_OK && reach(0, 1.f), "open");
    expect((reg.dirty & ZDOOR_DIRTY_ALL) == ZDOOR_DIRTY_ALL, "coupled");
    expect_open(0, 0.5f);
}
static void check_pinch(void)
{
    zdoor_view view;
    expect(zdoor_command(&reg, 1, ZDOOR_OPEN, 0) == ZDOOR_OK && reach(1, 1.f), "sslide");
    expect_open(1, 10.5f);
    expect(zdoor_push_actor(&reg, body_at(10.f)) == ZDOOR_OK, "body");
    expect(zdoor_command(&reg, 1, ZDOOR_CLOSE, 0) == ZDOOR_OK, "sclose");
    zdoor_step(&reg, 0.05f);
    expect(zdoor_read(&reg, 1, &view) == ZDOOR_OK && view.open_u == 1.f, "held");
    zdoor_step(&reg, 0.05f);
    expect(zdoor_read(&reg, 1, &view) == ZDOOR_OK && view.open_u < 1.f, "released");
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
    return a.open_u == b.open_u && a.target_u == b.target_u && a.health == b.health &&
           a.lock == b.lock && a.blocks == b.blocks && a.portal_open == b.portal_open &&
           a.nav_passable == b.nav_passable && a.occlusion_db == b.occlusion_db &&
           a.light_transmittance == b.light_transmittance && a.nav_cost == b.nav_cost && a.record_sum == b.record_sum && a.light_invalidate == b.light_invalidate;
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
    expect(zdoor_register(&fresh, ZDOOR_HINGED, ZDOOR_LOCKED, &spec, &pose, &id) == ZDOOR_OK, "fresh");
    expect(zdoor_load(&fresh, id, blob, n) == ZDOOR_OK, "fresh-load");
    expect(zdoor_read(&fresh, id, &view) == ZDOOR_OK && same_state(view, want), "fresh-match");
    m = zdoor_save(&fresh, id, again, sizeof again);
    expect(m == n && m > 0 && memcmp(again, blob, n) == 0, "fresh-bytes");
    expect(zpers_load(&slot, &snap) == true && snap.schema_version == ZDOOR_SCHEMA && snap.record.count == 10, "slot");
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
    expect(zdoor_step(&reg, 0.05f) == ZDOOR_OK, "disturb-step");
    expect(zdoor_read(&reg, 0, &view) == ZDOOR_OK && view.open_u < 1.f, "moved");
    expect(zdoor_load(&reg, 0, blob, n) == ZDOOR_OK, "restore");
    expect(zdoor_read(&reg, 0, &view) == ZDOOR_OK && same_state(view, want), "inplace");
    memcpy(bad, blob, n);
    bad[n - 1] ^= 0x5au;
    expect(zdoor_load(&reg, 0, bad, n) != ZDOOR_OK, "corrupt");
    expect(zdoor_read(&reg, 0, &view) == ZDOOR_OK && same_state(view, want), "untouched");
    check_roundtrip(want, blob, n);
}
static void check_bounds(void)
{
    uint8_t tiny[4] = {0};
    struct zcol_vec3 origin = {0.f, 0.f, 0.f};
    struct zcol_vec3 delta = {0.f, 0.f, 1.f};
    struct zcol_aabb bad = {{1.f, 0.f, 0.f}, {0.f, 1.f, 1.f}};
    expect(zdoor_command(&reg, 99, ZDOOR_OPEN, 0) == ZDOOR_ERR_ID, "bad-id");
    expect(zdoor_save(&reg, 0, tiny, sizeof tiny) == 0, "tiny");
    expect(zdoor_load(&reg, 0, tiny, 0) == ZDOOR_ERR_BUFFER, "empty");
    expect(zdoor_load(0, 0, tiny, sizeof tiny) == ZDOOR_ERR_ARG, "null");
    expect(zdoor_blocks_ray(&reg, 0, origin, delta, 0) == ZDOOR_ERR_ARG, "nohit");
    expect(zdoor_step(0, 0.05f) == ZDOOR_ERR_ARG, "nostep");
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
    expect(zdoor_register(&side, ZDOOR_HINGED, ZDOOR_UNLOCKED, &spec, &pose, &id) == ZDOOR_OK, "side");
    expect(zdoor_damage(&side, id, 0.6f) == ZDOOR_OK, "chip");
    expect(zdoor_read(&side, id, &view) == ZDOOR_OK && view.lock == ZDOOR_JAMMED, "jammed");
    expect(zdoor_command(&side, id, ZDOOR_CLOSE, 0) == ZDOOR_ERR_DENIED, "jamclose");
    expect(zdoor_damage(&side, id, 0.6f) == ZDOOR_OK, "smash");
    expect(zdoor_read(&side, id, &view) == ZDOOR_OK && view.lock == ZDOOR_BROKEN && view.health == 0.f, "broken");
}
static void check_full(void)
{
    zdoor_registry full;
    zdoor_span spec = span_of(0, 0, 1.f);
    zdoor_pose pose = pose_at(0.f);
    uint32_t id = 0, i;
    zdoor_init(&full);
    for (i = 0; i < ZDOOR_MAX; ++i)
        expect(zdoor_register(&full, ZDOOR_SLIDING, ZDOOR_UNLOCKED, &spec, &pose, &id) == ZDOOR_OK,
               "fill");
    expect(zdoor_register(&full, ZDOOR_SLIDING, ZDOOR_UNLOCKED, &spec, &pose, &id) == ZDOOR_ERR_FULL,
           "full");
}
static void check_key(void)
{
    zdoor_registry side;
    zdoor_span spec = span_of(0, 0, 1.f);
    zdoor_pose pose = pose_at(0.f);
    zdoor_view view;
    uint32_t id = 0;
    zdoor_init(&side);
    expect(zdoor_register(&side, ZDOOR_HINGED, ZDOOR_LOCKED, &spec, &pose, &id) == ZDOOR_ERR_ARG,
           "zerokey");
    expect(zdoor_register(&side, ZDOOR_HINGED, ZDOOR_UNLOCKED, &spec, &pose, &id) == ZDOOR_OK,
           "unkeyed");
    expect(zdoor_command(&side, id, ZDOOR_LOCK, 0) == ZDOOR_ERR_DENIED &&
               zdoor_set_lock(&side, id, ZDOOR_LOCKED) == ZDOOR_ERR_DENIED &&
               side.leaf[id].lock == ZDOOR_UNLOCKED, "nokeylock");
    spec.key_id = 4;
    expect(zdoor_register(&side, ZDOOR_HINGED, ZDOOR_LOCKED, &spec, &pose, &id) == ZDOOR_OK, "keyed");
    expect(zdoor_command(&side, id, ZDOOR_UNLOCK, 0) == ZDOOR_ERR_DENIED, "nokey");
    expect(zdoor_read(&side, id, &view) == ZDOOR_OK && view.lock == ZDOOR_LOCKED, "still");
}
static void check_fault(void)
{
    zdoor_registry side;
    zprt_graph empty;
    zprt_cell cell;
    zprt_portal hole;
    zdoor_span spec = span_of(4, 0, 1.f);
    zdoor_pose pose = pose_at(0.f);
    uint32_t id = 0;
    zdoor_init(&side);
    expect(zdoor_register(&side, ZDOOR_HINGED, ZDOOR_LOCKED, &spec, &pose, &id) == ZDOOR_OK, "freg");
    expect(zprt_graph_init(&empty, &cell, 1, &hole, 1) == ZPRT_OK, "emptyg");
    expect(zdoor_bind(&side, &empty, 0, 0, 0, 0) == ZDOOR_OK, "ebind");
    expect(zdoor_command(&side, id, ZDOOR_UNLOCK, 4) == ZDOOR_ERR_DEPEND, "unlock");
    expect(zdoor_set_lock(&side, id, ZDOOR_UNLOCKED) == ZDOOR_ERR_DEPEND, "set");
    expect(zdoor_damage(&side, id, 0.2f) == ZDOOR_ERR_DEPEND, "hurt");
    expect(zdoor_step(&side, 0.05f) == ZDOOR_ERR_DEPEND, "step");
    expect(side.leaf[id].lock == ZDOOR_LOCKED && side.leaf[id].health == 1.f && side.leaf[id].open_u == 0.f, "kept");
}
static void check_motion(void)
{
    zdoor_registry side;
    zdoor_span spec = span_of(0, 0, 1.f);
    zdoor_pose pose = pose_at(0.f);
    zdoor_leaf was;
    uint8_t blob[ZDOOR_BLOB + 8], again[ZDOOR_BLOB + 8];
    uint32_t id = 0;
    size_t n, m;
    zdoor_init(&side);
    expect(zdoor_register(&side, ZDOOR_AUTOMATIC, ZDOOR_UNLOCKED, &spec, &pose, &id) == ZDOOR_OK,
           "mreg");
    expect(zdoor_push_actor(&side, body_at(0.f)) == ZDOOR_OK && zdoor_step(&side, 0.05f) == ZDOOR_OK,
           "mstep");
    was = side.leaf[id];
    expect(was.vel != 0.f && was.hold_left != 0.f && was.open_u > 0.f && was.open_u < 1.f, "mid");
    memset(blob, 0x5a, sizeof blob);
    n = zdoor_save(&side, id, blob, sizeof blob);
    expect(n > 16 && n < sizeof blob && blob[n] == 0x5a, "wide");
    for (uint32_t k = 0; k < 8; ++k)
        expect(zdoor_step(&side, 0.05f) == ZDOOR_OK, "mdrift");
    expect(side.leaf[id].vel != was.vel && zdoor_load(&side, id, blob, n) == ZDOOR_OK, "mload");
    expect(side.leaf[id].vel == was.vel && side.leaf[id].hold_left == was.hold_left, "restored");
    m = zdoor_save(&side, id, again, sizeof again);
    expect(m == n && memcmp(again, blob, n) == 0, "exact");
}
static void check_poison(void)
{
    zdoor_registry side;
    zpers_slot bad;
    zpers_record rec = {0};
    zdoor_span spec = span_of(0, 0, 1.f);
    zdoor_pose pose = pose_at(0.f);
    uint8_t buf[ZDOOR_BLOB + 8], keep[ZDOOR_BLOB + 8];
    uint32_t id = 0;
    memset(&bad, 0, sizeof bad);
    memset(buf, 0x11, sizeof buf);
    memcpy(keep, buf, sizeof buf);
    expect(zpers_commit(&bad, 2, &rec, 0, 0) != 0, "poison");
    zdoor_init(&side);
    expect(zdoor_bind(&side, 0, 0, 0, 0, &bad) == ZDOOR_OK &&
               zdoor_register(&side, ZDOOR_SLIDING, ZDOOR_UNLOCKED, &spec, &pose, &id) == ZDOOR_OK,
           "preg");
    expect(zdoor_save(&side, id, buf, sizeof buf) == 0 && memcmp(buf, keep, sizeof buf) == 0,
           "nosave");
}
int main(void)
{
    uint64_t dig;
    zdoor_view view;
    boot();
    register_doors();
    expect_shut(0, 0.5f);
    expect_shut(3, 30.25f);
    expect(ray_hit(3, 30.75f) == 1, "leaf2");
    expect(zdoor_read(&reg, 0, &view) == ZDOOR_OK && view.light_invalidate == 0, "lamp");
    check_front();
    check_pinch();
    check_lobby();
    expect(zdoor_command(&reg, 3, ZDOOR_OPEN, 0) == ZDOOR_OK && reach(3, 1.f), "twin");
    expect_open(3, 30.25f);
    check_persist();
    check_bounds();
    check_damage();
    check_full();
    check_key();
    check_fault();
    check_motion();
    check_poison();
    dig = zdoor_digest(&reg);
    expect(dig == UINT64_C(0xdaedd9168e376c49), "golden");
    if (g_fail)
        return 1;
    printf("%016" PRIx64 "\n", dig);
    return 0;
}
