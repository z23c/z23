/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../src/room.h"

#include <float.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* Room digest pinned after the observed plaque order and lock releases.
 * Replace only when the room scenario itself changes. */
#define ZI_ROOM_DIGEST UINT64_C(0x50c15edf552bcbcd)

static alignas(max_align_t) unsigned char zi_mem[8192];

static int zi_fail(const char *msg)
{
    fprintf(stderr, "zinteract: %s\n", msg);
    return 1;
}

static struct zi_actor zi_actor(uint32_t id, float gaze_z)
{
    struct zi_actor actor;
    memset(&actor, 0, sizeof actor);
    actor.id = id;
    actor.capability_mask = 1u;
    actor.reach = 4.f;
    actor.gaze_dir.z = gaze_z;
    return actor;
}

static struct zi_affordance zi_aff(uint16_t verb, uint16_t flags, float hold, float cool)
{
    struct zi_affordance aff;
    memset(&aff, 0, sizeof aff);
    aff.verb = verb;
    aff.flags = flags;
    aff.radius = 4.f;
    aff.facing_cos = 0.2f;
    aff.priority = 1.f;
    aff.hold_s = hold;
    aff.cooldown_s = cool;
    return aff;
}

static enum zi_err zi_open(uint32_t targets, uint32_t sessions, struct zi_registry **out)
{
    size_t need = zi_registry_bytes(targets, 2, sessions);
    if (need == 0 || need > sizeof zi_mem) return ZI_ERR_FULL;
    return zi_registry_init(zi_mem, sizeof zi_mem, targets, 2, sessions, out);
}

static enum zi_err zi_add(struct zi_registry *reg, float z, uint32_t flags,
                          struct zi_affordance aff, zcontract_handle *out)
{
    struct zi_target_desc desc;
    memset(&desc, 0, sizeof desc);
    desc.node = (zscene_node_t)1;
    desc.point = (struct zcol_vec3){0.f, 0.f, z};
    desc.bounds.min = (struct zcol_vec3){-2.f, -2.f, -2.f};
    desc.bounds.max = (struct zcol_vec3){2.f, 2.f, 2.f};
    desc.flags = flags;
    desc.affordance_count = 1;
    desc.affordances[0] = aff;
    return zi_target_add(reg, &desc, out);
}

static int zi_test_init(void)
{
    struct zi_registry *reg = NULL;
    unsigned char *misaligned = zi_mem + 1;
    size_t need = zi_registry_bytes(1, 1, 1);
    if (zi_registry_init(NULL, 32, 1, 0, 1, &reg) != ZI_ERR_ARG) return zi_fail("init null");
    if (zi_registry_init(zi_mem, sizeof zi_mem, 1, 0, 1, NULL) != ZI_ERR_ARG) return zi_fail("init out");
    if (zi_registry_init(misaligned, sizeof zi_mem - 1u, 1, 0, 1, &reg) != ZI_ERR_ARG)
        return zi_fail("init align");
    if (need < 2 || zi_registry_init(zi_mem, need - 1u, 1, 1, 1, &reg) != ZI_ERR_FULL)
        return zi_fail("init short");
    if (zi_registry_init(zi_mem, sizeof zi_mem, 1, 0, 1, &reg) != ZI_OK) return zi_fail("init ok");
    return 0;
}

static int zi_test_facing(void)
{
    struct zi_registry *reg = NULL;
    struct zi_affordance aff = zi_aff(ZI_OPEN, 0, 0.f, 0.f);
    struct zi_actor actor = zi_actor(1u, -1.f);
    struct zi_candidate items[2];
    zcontract_handle target = 0;
    zcontract_handle session = 0;
    uint32_t count = 99;
    if (zi_open(1, 2, &reg) != ZI_OK) return zi_fail("facing init");
    if (zi_add(reg, 1.f, 0, aff, &target) != ZI_OK) return zi_fail("facing target");
    if (zi_begin(reg, &actor, target, 0, NULL, &session) != ZI_ERR_FACING) return zi_fail("facing");
    if (zi_query_focus(reg, &actor, items, 2, &count) != ZI_OK || count != 0)
        return zi_fail("facing focus");
    actor.gaze_dir.z = 1.f;
    if (zi_begin(reg, &actor, target, 0, NULL, &session) != ZI_OK) return zi_fail("facing turn");
    return 0;
}

static int zi_test_invalid_gaze(void)
{
    struct zi_registry *reg = NULL;
    struct zi_actor actor = zi_actor(1u, 0.f);
    uint32_t count = 0;
    if (zi_open(1, 1, &reg) != ZI_OK) return zi_fail("gaze init");
    if (zi_query_focus(reg, &actor, NULL, 0, &count) != ZI_ERR_ARG) return zi_fail("zero gaze");
    actor.gaze_dir.z = 1e-8f;
    if (zi_query_focus(reg, &actor, NULL, 0, &count) != ZI_ERR_ARG) return zi_fail("tiny gaze");
    actor.gaze_dir.z = FLT_MAX;
    if (zi_query_focus(reg, &actor, NULL, 0, &count) != ZI_ERR_ARG) return zi_fail("overflowing gaze");
    return 0;
}

static int zi_test_locked(void)
{
    struct zi_registry *reg = NULL;
    struct zi_affordance aff = zi_aff(ZI_OPEN, 0, 0.f, 0.f);
    struct zi_actor actor = zi_actor(1u, -1.f);
    struct zi_candidate items[2];
    zcontract_handle target = 0;
    zcontract_handle session = 0;
    uint32_t count = 99;
    if (zi_open(1, 2, &reg) != ZI_OK) return zi_fail("locked init");
    if (zi_add(reg, -1.f, ZI_LOCKED, aff, &target) != ZI_OK) return zi_fail("locked target");
    if (zi_begin(reg, &actor, target, 0, NULL, &session) != ZI_ERR_DENIED) return zi_fail("locked");
    if (zi_query_focus(reg, &actor, items, 2, &count) != ZI_OK || count != 0)
        return zi_fail("locked focus");
    if (zi_target_set_locked(reg, target, false) != ZI_OK) return zi_fail("unlock");
    if (zi_begin(reg, &actor, target, 0, NULL, &session) != ZI_OK) return zi_fail("unlocked");
    return 0;
}

static int zi_test_full(void)
{
    struct zi_registry *reg = NULL;
    struct zi_affordance aff = zi_aff(ZI_OPEN, 0, 0.f, 0.f);
    struct zi_actor first = zi_actor(1u, -1.f);
    struct zi_actor second = zi_actor(2u, -1.f);
    zcontract_handle target = 0;
    zcontract_handle held = 0;
    zcontract_handle extra = 0;
    if (zi_open(1, 1, &reg) != ZI_OK) return zi_fail("full init");
    if (zi_add(reg, -1.f, 0, aff, &target) != ZI_OK) return zi_fail("full target");
    if (zi_begin(reg, &first, target, 0, NULL, &held) != ZI_OK) return zi_fail("full begin");
    if (zi_begin(reg, &second, target, 0, NULL, &extra) != ZI_ERR_FULL) return zi_fail("full");
    if (zi_complete(reg, held, &first, NULL) != ZI_OK) return zi_fail("full complete");
    if (zi_session_phase(reg, held) != ZI_COOLDOWN) return zi_fail("full phase");
    if (zi_begin(reg, &second, target, 0, NULL, &extra) != ZI_ERR_FULL) return zi_fail("full slot");
    if (zi_tick(reg, held, &first, 0.f, NULL) != ZI_OK) return zi_fail("full tick");
    if (zi_begin(reg, &second, target, 0, NULL, &extra) != ZI_OK) return zi_fail("full after tick");
    if (zi_begin(reg, &first, target, 0, NULL, &held) != ZI_ERR_FULL) return zi_fail("full again");
    if (zi_cancel(reg, extra, &second, NULL) != ZI_OK) return zi_fail("full cancel");
    if (zi_begin(reg, &first, target, 0, NULL, &held) != ZI_OK) return zi_fail("full after cancel");
    return 0;
}

static int zi_test_stale(void)
{
    struct zi_registry *reg = NULL;
    struct zi_affordance aff = zi_aff(ZI_OPEN, 0, 0.f, 0.f);
    struct zi_actor actor = zi_actor(1u, -1.f);
    zcontract_handle target = 0;
    zcontract_handle older = 0;
    zcontract_handle newer = 0;
    if (zi_open(1, 1, &reg) != ZI_OK) return zi_fail("stale init");
    if (zi_add(reg, -1.f, 0, aff, &target) != ZI_OK) return zi_fail("stale target");
    if (zi_begin(reg, &actor, target, 0, NULL, &older) != ZI_OK) return zi_fail("stale begin");
    if (zi_cancel(reg, older, &actor, NULL) != ZI_OK) return zi_fail("stale retire");
    if (zi_begin(reg, &actor, target, 0, NULL, &newer) != ZI_OK) return zi_fail("stale reuse");
    if (older == newer) return zi_fail("stale generation");
    if (zi_cancel(reg, older, &actor, NULL) != ZI_ERR_STALE) return zi_fail("stale cancel");
    if (zi_tick(reg, older, &actor, 0.f, NULL) != ZI_ERR_STALE) return zi_fail("stale tick");
    if (zi_complete(reg, older, &actor, NULL) != ZI_ERR_STALE) return zi_fail("stale complete");
    if (zi_tick(reg, newer, &actor, 0.f, NULL) != ZI_OK) return zi_fail("stale live");
    if (zi_session_phase(reg, newer) != ZI_EXECUTED) return zi_fail("stale phase");
    return 0;
}

static int zi_test_ring(void)
{
    struct zi_registry *reg = NULL;
    struct zi_affordance aff = zi_aff(ZI_INSPECT, 0, 0.f, 0.f);
    struct zi_actor first = zi_actor(1u, -1.f);
    struct zi_actor second = zi_actor(2u, -1.f);
    struct zi_event slots[3];
    struct zi_log log = {.slots = slots, .capacity = 3};
    zcontract_handle target = 0;
    zcontract_handle session = 0;
    const uint32_t actors[] = {1u, 2u, 2u};
    const uint16_t kinds[] = {ZI_EV_EXECUTED, ZI_EV_FOCUS, ZI_EV_EXECUTED};
    if (zi_open(1, 2, &reg) != ZI_OK) return zi_fail("ring init");
    if (zi_add(reg, -1.f, 0, aff, &target) != ZI_OK) return zi_fail("ring target");
    if (zi_begin(reg, &first, target, 0, &log, &session) != ZI_OK) return zi_fail("ring first");
    if (zi_begin(reg, &second, target, 0, &log, &session) != ZI_OK) return zi_fail("ring second");
    if (zi_log_count(&log) != 3) return zi_fail("ring count");
    for (uint32_t i = 0; i < 3; i++) {
        const struct zi_event *event = zi_log_at(&log, i);
        if (!event || event->actor_id != actors[i] || event->kind != kinds[i])
            return zi_fail("ring order");
    }
    if (zi_log_at(&log, 3) != NULL) return zi_fail("ring range");
    return 0;
}

static int zi_test_clock(void)
{
    struct zi_registry *reg = NULL;
    struct zi_affordance aff = zi_aff(ZI_USE_CONTAINER, 0, 0.f, 2.f);
    struct zi_actor first = zi_actor(1u, -1.f);
    struct zi_actor second = zi_actor(2u, -1.f);
    zcontract_handle target = 0;
    zcontract_handle session = 0;
    if (zi_open(1, 2, &reg) != ZI_OK) return zi_fail("clock init");
    if (zi_add(reg, -1.f, 0, aff, &target) != ZI_OK) return zi_fail("clock target");
    first.time_s = 10.f;
    if (zi_begin(reg, &first, target, 0, NULL, &session) != ZI_OK) return zi_fail("clock begin");
    second.time_s = 11.5f;
    if (zi_begin(reg, &second, target, 0, NULL, &session) != ZI_ERR_COOLDOWN)
        return zi_fail("clock shared");
    second.time_s = 12.f;
    if (zi_begin(reg, &second, target, 0, NULL, &session) != ZI_OK) return zi_fail("clock open");
    return 0;
}

static int zi_test_los(void)
{
    struct zi_registry *reg = NULL;
    struct zi_affordance aff = zi_aff(ZI_SIT, (uint16_t)(ZI_EXCLUSIVE | ZI_NEED_LOS), 0.5f, 0.f);
    struct zi_actor holder = zi_actor(1u, -1.f);
    struct zi_actor other = zi_actor(2u, -1.f);
    struct zi_event slots[8];
    struct zi_log log = {.slots = slots, .capacity = 8};
    struct zcol_aabb wall = {{-0.25f, -0.25f, -0.7f}, {0.25f, 0.25f, -0.3f}};
    zcontract_handle target = 0;
    zcontract_handle session = 0;
    zcontract_handle blocked = 0;
    zcontract_handle next = 0;
    const struct zi_event *last;
    /* The second actor can still see the chair from the side after the wall appears. */
    other.position.x = 2.f;
    other.gaze_origin = other.position;
    other.gaze_dir.x = -2.f;
    if (zi_open(1, 2, &reg) != ZI_OK) return zi_fail("los init");
    if (zi_add(reg, -1.f, 0, aff, &target) != ZI_OK) return zi_fail("los target");
    if (zi_begin(reg, &holder, target, 0, &log, &session) != ZI_OK) return zi_fail("los begin");
    if (zi_session_phase(reg, session) != ZI_HOLDING) return zi_fail("los hold");
    if (zi_begin(reg, &other, target, 0, &log, &blocked) != ZI_ERR_OCCUPIED) return zi_fail("los occupied");
    if (zi_occluder_add(reg, wall) != ZI_OK) return zi_fail("los wall");
    if (zi_tick(reg, session, &holder, 0.1f, &log) != ZI_ERR_INTERRUPTED) return zi_fail("los interrupt");
    last = zi_log_at(&log, zi_log_count(&log) - 1u);
    if (!last || last->kind != ZI_EV_INTERRUPT || last->reason != (uint32_t)ZI_ERR_OCCLUDED)
        return zi_fail("los reason");
    if (zi_begin(reg, &other, target, 0, NULL, &next) != ZI_OK) return zi_fail("los release");
    if (zi_session_phase(reg, next) != ZI_HOLDING) return zi_fail("los next");
    if (zi_cancel(reg, next, &other, NULL) != ZI_OK) return zi_fail("los cleanup");
    return 0;
}

int main(void)
{
    uint64_t digest = 0;
    if (zi_test_init() || zi_test_facing() || zi_test_invalid_gaze() || zi_test_locked() || zi_test_full() ||
        zi_test_stale() || zi_test_ring() || zi_test_clock() || zi_test_los())
        return 1;
    if (zi_room_run(&digest) != 0) return 1;
    if (digest != ZI_ROOM_DIGEST) {
        fprintf(stderr, "zinteract digest %016" PRIx64 " != %016" PRIx64 "\n",
                digest, ZI_ROOM_DIGEST);
        return 1;
    }
    if (printf("%016" PRIx64 "\n", digest) < 0) return 1;
    return 0;
}
