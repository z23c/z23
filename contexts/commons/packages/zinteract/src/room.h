/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZINTERACT_ROOM_H
#define ZINTERACT_ROOM_H

#include "zinteract/zinteract.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* Room acceptance shared by tests/test_zinteract.c and app/main.c.
 * Door OPEN/LOCK, exclusive chair SIT, remote PICK_UP, exclusive 0.5 s
 * cabinet OPEN, and a safe behind one solid wall. Gaze at equal distance
 * prefers the chair. Plaque order folds the observed target and affordance
 * indices. Exclusive locks release on complete, cancel, and interrupt.
 */

struct zi_room {
    struct zscene *scene;
    struct zi_registry *reg;
    struct zi_log log;
    zscene_node_t root;
    zcontract_handle door, chair, remote, cabinet, safe, plaque_a, plaque_b;
    uint32_t focus_count, top_verb, top_index, remote_rank, mask0_count;
    int32_t top_score;
    uint32_t sit_a, sit_b, interrupt_err, done_phase, cool_phase;
    uint32_t cd0, cd1, cd2;
    uint32_t plaque_targets[2], plaque_affordances[2];
    uint32_t after_complete, after_cancel, after_break;
};

static int zi_room_fail(const char *msg)
{
    fprintf(stderr, "zinteract room: %s\n", msg);
    return 1;
}

static struct zi_affordance zi_room_aff(uint16_t verb, uint16_t flags, float priority,
                                        float hold, float cooldown, uint32_t mask)
{
    struct zi_affordance aff;
    memset(&aff, 0, sizeof aff);
    aff.verb = verb;
    aff.flags = flags;
    aff.radius = 4.f;
    aff.facing_cos = 0.2f;
    aff.priority = priority;
    aff.hold_s = hold;
    aff.cooldown_s = cooldown;
    aff.require_mask = mask;
    return aff;
}

static struct zi_actor zi_room_actor(uint32_t id, float x, float y, float z, uint32_t mask)
{
    struct zi_actor actor;
    memset(&actor, 0, sizeof actor);
    actor.id = id;
    actor.capability_mask = mask;
    actor.time_s = 0.f;
    actor.reach = 3.5f;
    actor.position = (struct zcol_vec3){x, y, z};
    actor.gaze_origin = actor.position;
    actor.gaze_dir = (struct zcol_vec3){0.f, 0.f, -1.f};
    return actor;
}

static int zi_room_place(struct zscene *scene, zscene_node_t node, float x, float y, float z)
{
    float pos[3] = {x, y, z};
    float rot[4] = {0.f, 0.f, 0.f, 1.f};
    float scale[3] = {1.f, 1.f, 1.f};
    if (!zscene_node_set_local_trs(scene, node, pos, rot, scale)) return 1;
    return 0;
}

static int zi_room_span(void)
{
    float x = 1.25f;
    float z = -0x1.8fae0cp0f;
    float x2 = x * x;
    float z2 = z * z;
    if (x2 + z2 != 4.f) return 1;
    return 0;
}

static int zi_room_open_storage(struct zi_room *room)
{
    static alignas(max_align_t) unsigned char scene_mem[32768];
    static alignas(max_align_t) unsigned char reg_mem[16384];
    static struct zi_event events[64];
    static struct zscene scene;
    size_t scene_need = zscene_bytes_needed(16, 0, 0);
    size_t reg_need = zi_registry_bytes(8, 4, 8);
    memset(room, 0, sizeof *room);
    if (scene_need == 0 || scene_need > sizeof scene_mem) return zi_room_fail("scene storage");
    if (reg_need == 0 || reg_need > sizeof reg_mem) return zi_room_fail("registry storage");
    if (!zscene_init(&scene, scene_mem, sizeof scene_mem, 16, 0, 0)) return zi_room_fail("scene");
    if (zi_registry_init(reg_mem, sizeof reg_mem, 8, 4, 8, &room->reg) != ZI_OK)
        return zi_room_fail("registry");
    room->scene = &scene;
    room->log.slots = events;
    room->log.capacity = 64;
    return 0;
}

static enum zi_err zi_room_add(struct zi_room *room, zscene_node_t node,
                               const struct zi_affordance *affs, uint32_t count,
                               zcontract_handle *out)
{
    struct zi_target_desc desc;
    struct zcol_vec3 point;
    enum zi_err err = zi_point_from_node(room->scene, node, &point);
    uint32_t i;
    if (err != ZI_OK) return err;
    memset(&desc, 0, sizeof desc);
    desc.node = node;
    desc.point = point;
    desc.bounds.min = (struct zcol_vec3){point.x - 0.2f, point.y - 0.2f, point.z - 0.2f};
    desc.bounds.max = (struct zcol_vec3){point.x + 0.2f, point.y + 0.2f, point.z + 0.2f};
    desc.affordance_count = count;
    for (i = 0; i < count && i < ZI_AFFORDANCE_CAP; i++) desc.affordances[i] = affs[i];
    return zi_target_add(room->reg, &desc, out);
}

static int zi_room_one(struct zi_room *room, const char *name, float x, float y, float z,
                       struct zi_affordance aff, zcontract_handle *out)
{
    zscene_node_t node = zscene_node_create(room->scene, name, room->root);
    if (node == ZSCENE_NODE_NULL) return zi_room_fail(name);
    if (zi_room_place(room->scene, node, x, y, z) != 0) return zi_room_fail(name);
    if (zi_room_add(room, node, &aff, 1, out) != ZI_OK) return zi_room_fail(name);
    return 0;
}

static int zi_room_door(struct zi_room *room)
{
    struct zi_affordance affs[2];
    zscene_node_t door;
    room->root = zscene_node_create(room->scene, "room", ZSCENE_NODE_NULL);
    door = zscene_node_create(room->scene, "door", room->root);
    if (room->root == ZSCENE_NODE_NULL || door == ZSCENE_NODE_NULL) return zi_room_fail("door node");
    if (zi_room_place(room->scene, room->root, 0.f, 0.f, 0.f) != 0) return zi_room_fail("room place");
    if (zi_room_place(room->scene, door, 2.f, 1.5f, -1.5f) != 0) return zi_room_fail("door place");
    affs[0] = zi_room_aff(ZI_OPEN, ZI_NEED_LOS, 1.f, 0.f, 0.f, 0u);
    affs[1] = zi_room_aff(ZI_LOCK, ZI_NEED_LOS, 1.f, 0.f, 0.f, 0u);
    if (zi_room_add(room, door, affs, 2, &room->door) != ZI_OK) return zi_room_fail("door add");
    return 0;
}

static int zi_room_props(struct zi_room *room)
{
    struct zi_affordance sit = zi_room_aff(ZI_SIT, (uint16_t)(ZI_EXCLUSIVE | ZI_NEED_LOS), 2.f, 0.f, 0.f, 0u);
    struct zi_affordance pick = zi_room_aff(ZI_PICK_UP, ZI_NEED_LOS, 2.f, 0.f, 1.f, 0x1u);
    struct zi_affordance cabinet = zi_room_aff(ZI_OPEN, (uint16_t)(ZI_EXCLUSIVE | ZI_NEED_LOS), 1.f, 0.5f, 0.f, 0u);
    struct zi_affordance safe = zi_room_aff(ZI_OPEN, ZI_NEED_LOS, 40.f, 0.f, 0.f, 0u);
    struct zi_affordance plaque = zi_room_aff(ZI_INSPECT, ZI_NEED_LOS, 0.1f, 0.f, 0.f, 0u);
    if (zi_room_span() != 0) return zi_room_fail("remote span");
    if (zi_room_one(room, "chair", 0.f, 1.5f, -2.f, sit, &room->chair) != 0) return 1;
    if (zi_room_one(room, "remote", 1.25f, 1.5f, -0x1.8fae0cp0f, pick, &room->remote) != 0) return 1;
    if (zi_room_one(room, "cabinet", -1.5f, 1.f, -1.f, cabinet, &room->cabinet) != 0) return 1;
    if (zi_room_one(room, "safe", 0.f, 1.5f, -3.2f, safe, &room->safe) != 0) return 1;
    if (zi_room_one(room, "plaque-a", 0.f, 1.5f, -0.5f, plaque, &room->plaque_a) != 0) return 1;
    if (zi_room_one(room, "plaque-b", 0.f, 1.5f, -0.5f, plaque, &room->plaque_b) != 0) return 1;
    return 0;
}

static int zi_room_wall(struct zi_registry *reg)
{
    struct zcol_aabb wall = {{-0.6f, 0.f, -2.7f}, {0.6f, 3.f, -2.4f}};
    if (zi_occluder_add(reg, wall) != ZI_OK) return zi_room_fail("wall");
    return 0;
}

static int zi_room_build(struct zi_room *room)
{
    if (zi_room_open_storage(room) != 0) return 1;
    if (zi_room_door(room) != 0) return 1;
    if (zi_room_props(room) != 0) return 1;
    if (zi_room_wall(room->reg) != 0) return 1;
    return 0;
}

static int zi_room_find(const struct zi_candidate *items, uint32_t count, zcontract_handle handle)
{
    uint32_t i;
    for (i = 0; i < count; i++) {
        if (items[i].target == handle) return (int)i;
    }
    return -1;
}

static int zi_room_rank(struct zi_room *room, const struct zi_candidate *items, uint32_t count)
{
    int chair = zi_room_find(items, count, room->chair);
    int remote = zi_room_find(items, count, room->remote);
    int safe = zi_room_find(items, count, room->safe);
    int first = zi_room_find(items, count, room->plaque_a);
    int second = zi_room_find(items, count, room->plaque_b);
    if (count != 7 || chair != 0 || items[0].verb != ZI_SIT) return zi_room_fail("focus rank");
    if (remote <= 0 || safe != -1) return zi_room_fail("occlusion or remote");
    if (first < 0 || second != first + 1) return zi_room_fail("tie order");
    if (items[first].score_milli != items[second].score_milli) return zi_room_fail("tie score");
    if (items[first].target_index >= items[second].target_index) return zi_room_fail("tie id");
    if (items[0].score_milli <= items[remote].score_milli) return zi_room_fail("gaze");
    room->focus_count = count;
    room->top_score = items[0].score_milli;
    room->top_verb = items[0].verb;
    room->top_index = items[0].target_index;
    room->remote_rank = (uint32_t)remote;
    room->plaque_targets[0] = items[first].target_index;
    room->plaque_affordances[0] = items[first].affordance_index;
    room->plaque_targets[1] = items[second].target_index;
    room->plaque_affordances[1] = items[second].affordance_index;
    return 0;
}

static int zi_room_focus(struct zi_room *room)
{
    struct zi_candidate items[8];
    struct zi_actor actor = zi_room_actor(1u, 0.f, 1.5f, 0.f, 0x1u);
    uint32_t count = 0;
    if (zi_query_focus(room->reg, &actor, items, 8, &count) != ZI_OK) return zi_room_fail("query");
    if (zi_room_rank(room, items, count) != 0) return 1;
    actor.capability_mask = 0;
    if (zi_query_focus(room->reg, &actor, items, 8, &count) != ZI_OK) return zi_room_fail("mask query");
    if (zi_room_find(items, count, room->remote) >= 0) return zi_room_fail("mask");
    if (zi_room_find(items, count, room->chair) != 0) return zi_room_fail("mask chair");
    if (count != 6) return zi_room_fail("mask count");
    room->mask0_count = count;
    return 0;
}

static int zi_room_listed(struct zi_room *room, const struct zi_actor *actor, zcontract_handle handle)
{
    struct zi_candidate items[8];
    uint32_t count = 0;
    if (zi_query_focus(room->reg, actor, items, 8, &count) != ZI_OK) return 1;
    if (zi_room_find(items, count, handle) < 0) return 1;
    return 0;
}

static int zi_room_sit(struct zi_room *room)
{
    struct zi_actor first = zi_room_actor(1u, 0.f, 1.5f, 0.f, 0x1u);
    struct zi_actor second = zi_room_actor(2u, 0.f, 1.5f, 0.f, 0x1u);
    zcontract_handle seated = 0;
    zcontract_handle blocked = 0;
    zcontract_handle next = 0;
    enum zi_err taken = zi_begin(room->reg, &first, room->chair, 0, &room->log, &seated);
    enum zi_err denied = zi_begin(room->reg, &second, room->chair, 0, &room->log, &blocked);
    if (taken != ZI_OK || zi_session_phase(room->reg, seated) != ZI_EXECUTED)
        return zi_room_fail("sit");
    if (denied != ZI_ERR_OCCUPIED) return zi_room_fail("occupied");
    if (zi_room_listed(room, &second, room->chair) != 0) return zi_room_fail("occupied focus");
    if (zi_complete(room->reg, seated, &first, &room->log) != ZI_OK) return zi_room_fail("sit complete");
    if (zi_session_phase(room->reg, seated) != ZI_COOLDOWN) return zi_room_fail("sit complete phase");
    taken = zi_begin(room->reg, &second, room->chair, 0, &room->log, &next);
    if (taken != ZI_OK || zi_session_phase(room->reg, next) != ZI_EXECUTED)
        return zi_room_fail("sit after complete");
    room->after_complete = (uint32_t)zi_session_phase(room->reg, next);
    if (zi_complete(room->reg, next, &second, &room->log) != ZI_OK) return zi_room_fail("sit release");
    room->sit_a = (uint32_t)ZI_OK;
    room->sit_b = (uint32_t)denied;
    return 0;
}

static int zi_room_sit_cancel(struct zi_room *room)
{
    struct zi_actor first = zi_room_actor(1u, 0.f, 1.5f, 0.f, 0x1u);
    struct zi_actor second = zi_room_actor(6u, 0.f, 1.5f, 0.f, 0x1u);
    zcontract_handle seated = 0;
    zcontract_handle blocked = 0;
    zcontract_handle next = 0;
    enum zi_err taken = zi_begin(room->reg, &first, room->chair, 0, &room->log, &seated);
    enum zi_err denied = zi_begin(room->reg, &second, room->chair, 0, &room->log, &blocked);
    if (taken != ZI_OK || denied != ZI_ERR_OCCUPIED) return zi_room_fail("sit cancel hold");
    if (zi_cancel(room->reg, seated, &first, &room->log) != ZI_OK) return zi_room_fail("sit cancel");
    if (zi_session_phase(room->reg, seated) != ZI_IDLE) return zi_room_fail("sit cancel phase");
    taken = zi_begin(room->reg, &second, room->chair, 0, &room->log, &next);
    if (taken != ZI_OK || zi_session_phase(room->reg, next) != ZI_EXECUTED)
        return zi_room_fail("sit after cancel");
    room->after_cancel = (uint32_t)zi_session_phase(room->reg, next);
    if (zi_cancel(room->reg, next, &second, &room->log) != ZI_OK) return zi_room_fail("sit cancel release");
    return 0;
}

static int zi_room_walk(struct zi_room *room)
{
    struct zi_actor actor = zi_room_actor(3u, 0.f, 1.5f, 0.f, 0x1u);
    struct zi_actor other = zi_room_actor(5u, 0.f, 1.5f, 0.f, 0x1u);
    zcontract_handle session = 0;
    zcontract_handle blocked = 0;
    zcontract_handle next = 0;
    enum zi_err err = zi_begin(room->reg, &actor, room->cabinet, 0, &room->log, &session);
    if (err != ZI_OK || zi_session_phase(room->reg, session) != ZI_HOLDING) return zi_room_fail("hold begin");
    err = zi_tick(room->reg, session, &actor, 0.25f, &room->log);
    if (err != ZI_OK || zi_session_phase(room->reg, session) != ZI_HOLDING) return zi_room_fail("hold 0.25");
    err = zi_begin(room->reg, &other, room->cabinet, 0, &room->log, &blocked);
    if (err != ZI_ERR_OCCUPIED) return zi_room_fail("hold occupied");
    actor.position.z = 8.f;
    actor.gaze_origin.z = 8.f;
    err = zi_tick(room->reg, session, &actor, 0.25f, &room->log);
    if (err != ZI_ERR_INTERRUPTED) return zi_room_fail("walk interrupt");
    if (zi_session_phase(room->reg, session) != ZI_IDLE) return zi_room_fail("walk phase");
    err = zi_begin(room->reg, &other, room->cabinet, 0, &room->log, &next);
    if (err != ZI_OK || zi_session_phase(room->reg, next) != ZI_HOLDING)
        return zi_room_fail("hold after interrupt");
    room->after_break = (uint32_t)zi_session_phase(room->reg, next);
    if (zi_cancel(room->reg, next, &other, &room->log) != ZI_OK) return zi_room_fail("hold after cancel");
    if (zi_cancel(room->reg, session, &actor, &room->log) != ZI_ERR_STALE) return zi_room_fail("stale cancel");
    room->interrupt_err = ZI_ERR_INTERRUPTED;
    return 0;
}

static int zi_room_finish(struct zi_room *room)
{
    struct zi_actor actor = zi_room_actor(3u, 0.f, 1.5f, 0.f, 0x1u);
    zcontract_handle session = 0;
    enum zi_err err = zi_begin(room->reg, &actor, room->cabinet, 0, &room->log, &session);
    if (err != ZI_OK) return zi_room_fail("rehold");
    err = zi_tick(room->reg, session, &actor, 0.25f, &room->log);
    if (err != ZI_OK || zi_session_phase(room->reg, session) != ZI_HOLDING) return zi_room_fail("rehold tick");
    err = zi_tick(room->reg, session, &actor, 0.25f, &room->log);
    if (err != ZI_OK || zi_session_phase(room->reg, session) != ZI_EXECUTED) return zi_room_fail("hold done");
    room->done_phase = ZI_EXECUTED;
    err = zi_complete(room->reg, session, &actor, &room->log);
    if (err != ZI_OK || zi_session_phase(room->reg, session) != ZI_COOLDOWN) return zi_room_fail("complete");
    room->cool_phase = ZI_COOLDOWN;
    return 0;
}

static int zi_room_cool(struct zi_room *room)
{
    struct zi_actor actor = zi_room_actor(4u, 0.f, 1.5f, 0.f, 0x1u);
    zcontract_handle session = 0;
    enum zi_err first = zi_begin(room->reg, &actor, room->remote, 0, &room->log, &session);
    enum zi_err blocked = zi_begin(room->reg, &actor, room->remote, 0, &room->log, &session);
    enum zi_err again;
    actor.time_s = 1.f;
    again = zi_begin(room->reg, &actor, room->remote, 0, &room->log, &session);
    if (first != ZI_OK || blocked != ZI_ERR_COOLDOWN || again != ZI_OK) return zi_room_fail("cooldown");
    room->cd0 = (uint32_t)first;
    room->cd1 = (uint32_t)blocked;
    room->cd2 = (uint32_t)again;
    return 0;
}

static void zi_room_u32(struct zcontract_digest *digest, uint32_t value)
{
    unsigned char bytes[4] = {
        (unsigned char)value, (unsigned char)(value >> 8),
        (unsigned char)(value >> 16), (unsigned char)(value >> 24)
    };
    zcontract_digest_update(digest, bytes, 4);
}

static uint64_t zi_room_digest(const struct zi_room *room)
{
    struct zcontract_digest digest;
    uint64_t log_digest = zi_log_digest(&room->log);
    zcontract_digest_init(&digest);
    zi_room_u32(&digest, room->focus_count);
    zi_room_u32(&digest, room->top_verb);
    zi_room_u32(&digest, (uint32_t)room->top_score);
    zi_room_u32(&digest, room->top_index);
    zi_room_u32(&digest, room->remote_rank);
    zi_room_u32(&digest, room->mask0_count);
    zi_room_u32(&digest, room->sit_a);
    zi_room_u32(&digest, room->sit_b);
    zi_room_u32(&digest, room->interrupt_err);
    zi_room_u32(&digest, room->done_phase);
    zi_room_u32(&digest, room->cool_phase);
    zi_room_u32(&digest, room->cd0);
    zi_room_u32(&digest, room->cd1);
    zi_room_u32(&digest, room->cd2);
    zi_room_u32(&digest, room->plaque_targets[0]);
    zi_room_u32(&digest, room->plaque_affordances[0]);
    zi_room_u32(&digest, room->plaque_targets[1]);
    zi_room_u32(&digest, room->plaque_affordances[1]);
    zi_room_u32(&digest, room->after_complete);
    zi_room_u32(&digest, room->after_cancel);
    zi_room_u32(&digest, room->after_break);
    zi_room_u32(&digest, (uint32_t)log_digest);
    zi_room_u32(&digest, (uint32_t)(log_digest >> 32));
    return zcontract_digest_finish(&digest);
}

static int zi_room_run(uint64_t *digest)
{
    struct zi_room room;
    if (!digest) return 1;
    if (zi_room_build(&room) != 0) return 1;
    if (zi_room_focus(&room) != 0) return 1;
    if (zi_room_sit(&room) != 0) return 1;
    if (zi_room_sit_cancel(&room) != 0) return 1;
    if (zi_room_walk(&room) != 0) return 1;
    if (zi_room_finish(&room) != 0) return 1;
    if (zi_room_cool(&room) != 0) return 1;
    *digest = zi_room_digest(&room);
    return 0;
}

#endif
