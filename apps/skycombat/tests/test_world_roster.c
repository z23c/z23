/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
/* purpose: unit tests for the authoritative 256-player world roster: capacity
 * and team balance, idempotent join, endpoint-bound sessions, monotonic ids,
 * wrap-safe timeout eviction and respawn, entity flags and the spawn lattice. */
#include "sky_combat/world_roster.h"

#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PLAYERS WORLD_ROSTER_MAX_PLAYERS
#define MASK_WORDS 4u
#define NONCE_BASE 0xC11E5u /* player p joins with client_nonce NONCE_BASE + p */
#define LEAVE_SLOTS 9u

static int g_failures = 0;
static float g_pos[PLAYERS][3];
static float g_yaw[PLAYERS];

/* Word boundaries and both ends of the bitmap, chosen for the leave/rejoin test. */
static const uint16_t g_leaving[LEAVE_SLOTS] = {0, 1, 63, 64, 127, 128, 191, 200, 255};

static void check_cond(bool ok, const char *expr, int line)
{
    if (!ok) {
        fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        g_failures++;
    }
}

#define CHECK(expr) check_cond((expr), #expr, __LINE__)

/* A distinct, usable endpoint per player: 10.0.hi.lo, port 4000 + p, pad 0. */
static struct world_endpoint ep_of(unsigned player)
{
    struct world_endpoint ep = {{10, 0, (uint8_t)(player >> 8), (uint8_t)player},
                                (uint16_t)(4000u + player), 0};
    return ep;
}

/* Join player p at now_tick, expecting success; returns the slot it took. */
static uint16_t join_ok(struct world_roster *r, unsigned player, uint32_t now_tick)
{
    uint16_t slot = 0xFFFFu;
    CHECK(world_roster_join(r, ep_of(player), NONCE_BASE + player, now_tick, &slot) == WORLD_ROSTER_OK);
    return slot;
}

static bool mask_bit(const struct world_roster *r, unsigned slot)
{
    return ((r->active_mask[slot >> 6] >> (slot & 63u)) & 1u) != 0u;
}

/* Every field of the slot is zero. All fields are unsigned, so their sum is
 * zero exactly when each one is. */
static bool slot_zeroed(const struct world_roster *r, unsigned slot)
{
    const struct world_player_slot *s = &r->slots[slot];
    return (uint64_t)s->occupied + s->alive + s->slot_index + s->spawn_gen + s->team + s->hp
         + s->entity_id + s->session_id + s->client_nonce + s->joined_tick + s->last_heard_tick
         + s->respawn_at_tick + s->score + s->kills + s->deaths + s->rings_cleared
         + s->ep.port + s->ep.pad + s->ep.ipv4[0] + s->ep.ipv4[1] + s->ep.ipv4[2] + s->ep.ipv4[3]
         == 0u;
}

/* What join writes for player p = slot p of a fresh roster. */
static void check_admitted_slot(const struct world_roster *r, unsigned slot)
{
    const struct world_player_slot *s = &r->slots[slot];
    const struct world_endpoint want = ep_of(slot);
    const bool red = slot % 2u == 0u; /* a tie goes to RED, so the teams alternate */
    CHECK(mask_bit(r, slot));
    CHECK(s->occupied);
    CHECK(s->alive);
    CHECK(s->hp == WORLD_ROSTER_MAX_HP);
    CHECK(s->slot_index == slot);
    CHECK(s->spawn_gen == 1u);
    CHECK(s->entity_id == slot + 1u); /* ids start at 1 */
    CHECK(s->session_id == slot + 1u);
    CHECK(s->team == (red ? WORLD_TEAM_RED : WORLD_TEAM_BLUE));
    CHECK(s->joined_tick == 100u);
    CHECK(s->last_heard_tick == 100u);
    CHECK(s->client_nonce == NONCE_BASE + slot);
    CHECK(memcmp(&s->ep, &want, sizeof want) == 0); /* address, port and pad 0 */
}

/* 1. Fill all 256 slots. */
static void test_fill_all_slots(struct world_roster *r)
{
    world_roster_init(r, 7u);
    for (unsigned player = 0; player < PLAYERS; ++player) {
        CHECK(join_ok(r, player, 100u) == player); /* the lowest free slot, in order */
    }
    CHECK(r->active_count == 256u);
    CHECK(r->team_red_count == 128u);
    CHECK(r->team_blue_count == 128u);
    for (unsigned word = 0; word < MASK_WORDS; ++word) CHECK(r->active_mask[word] == UINT64_MAX);
    for (unsigned slot = 0; slot < PLAYERS; ++slot) check_admitted_slot(r, slot);
}

/* 2. The 257th join is refused and writes nothing. */
static void test_full_roster(struct world_roster *r)
{
    uint16_t slot = 0xBEEFu;
    CHECK(WORLD_ROSTER_MAX_PLAYERS == 256u);
    CHECK(world_roster_join(r, ep_of(256u), NONCE_BASE + 256u, 100u, &slot) == WORLD_ROSTER_FULL);
    CHECK(slot == 0xBEEFu); /* *out_slot is left unmodified */
    CHECK(r->active_count == 256u);
    CHECK(r->team_red_count == 128u);
    CHECK(r->team_blue_count == 128u);
    CHECK(r->next_entity_id == 257u); /* no id consumed */
    CHECK(r->next_session_id == 257u);
    for (unsigned word = 0; word < MASK_WORDS; ++word) CHECK(r->active_mask[word] == UINT64_MAX);
}

/* 3. A JOIN retry from the same (endpoint, nonce) is idempotent. */
static void check_duplicate(struct world_roster *r, unsigned player)
{
    struct world_endpoint ep = ep_of(player);
    ep.pad = 0x5A5Au; /* pad is not part of the comparison */
    uint16_t slot = 0xFFFFu;
    const struct world_player_slot *s = &r->slots[player];
    CHECK(world_roster_join(r, ep, NONCE_BASE + player, 999u, &slot) == WORLD_ROSTER_DUPLICATE);
    CHECK(slot == player); /* the very same slot */
    CHECK(s->entity_id == player + 1u);
    CHECK(s->session_id == player + 1u);
    CHECK(s->joined_tick == 100u); /* a duplicate writes nothing, not even liveness */
    CHECK(s->last_heard_tick == 100u);
    CHECK(s->ep.pad == 0u);
    CHECK(s->hp == WORLD_ROSTER_MAX_HP);
}

static void test_duplicate_join(struct world_roster *r)
{
    for (unsigned probe = 0; probe < PLAYERS; probe += 37u) check_duplicate(r, probe);
    uint16_t slot = 0xFFFFu;
    /* The key is the pair. Another nonce from a known endpoint, and a known
     * nonce from another endpoint, are new peers: the full roster says FULL. */
    CHECK(world_roster_join(r, ep_of(5u), NONCE_BASE + 999u, 100u, &slot) == WORLD_ROSTER_FULL);
    CHECK(world_roster_join(r, ep_of(305u), NONCE_BASE + 5u, 100u, &slot) == WORLD_ROSTER_FULL);
    CHECK(slot == 0xFFFFu);
    CHECK(r->active_count == 256u);
    CHECK(r->next_entity_id == 257u);
    CHECK(r->next_session_id == 257u);
}

/* 4. Every way to present a session id other than from its own endpoint fails. */
static void check_spoof_rejected(struct world_roster *r, unsigned player)
{
    const uint64_t sid = r->slots[player].session_id;
    struct world_endpoint ep = ep_of(player);
    CHECK(world_roster_find_session(r, sid, ep) == &r->slots[player]); /* the real one */
    ep.port = (uint16_t)(ep.port + 1u); /* same address, another source port */
    CHECK(world_roster_find_session(r, sid, ep) == NULL);
    ep = ep_of(player);
    ep.ipv4[3] = (uint8_t)(ep.ipv4[3] + 1u); /* another host, same port */
    CHECK(world_roster_find_session(r, sid, ep) == NULL);
    /* a real peer's endpoint replaying it */
    CHECK(world_roster_find_session(r, sid, ep_of((player + 1u) % PLAYERS)) == NULL);
    CHECK(world_roster_find_session(r, sid, (struct world_endpoint){0}) == NULL);
    CHECK(world_roster_find_session(r, sid + 0x80000000u, ep_of(player)) == NULL); /* unknown */
}

static void test_spoofed_endpoint(struct world_roster *r)
{
    for (unsigned probe = 0; probe < PLAYERS; probe += 53u) check_spoof_rejected(r, probe);
    struct world_endpoint ep = ep_of(7u); /* pad is not part of the identity */
    ep.pad = 0xFFFFu;
    CHECK(world_roster_find_session(r, r->slots[7].session_id, ep) == &r->slots[7]);
    CHECK(world_roster_find_session(r, 0u, ep_of(0u)) == NULL); /* never issued */
    CHECK(world_roster_find_session(NULL, 1u, ep_of(0u)) == NULL);
}

/* No occupied slot holds an id a departed player had. */
static void check_no_reissued_ids(const struct world_roster *r, const uint32_t *old_entity,
                                  const uint64_t *old_session)
{
    for (unsigned slot = 0; slot < PLAYERS; ++slot) {
        const struct world_player_slot *s = &r->slots[slot];
        CHECK(mask_bit(r, slot));
        CHECK(s->occupied);
        for (unsigned i = 0; i < LEAVE_SLOTS; ++i) {
            CHECK(s->entity_id != old_entity[i]);
            CHECK(s->session_id != old_session[i]);
        }
    }
}

/* 5b. The same peers come back in reverse order: each takes the lowest free
 * slot with ids issued after every earlier one. */
static void rejoin_all(struct world_roster *r, const uint32_t *old_entity, const uint64_t *old_session)
{
    const uint32_t next_entity = r->next_entity_id;
    const uint64_t next_session = r->next_session_id;
    for (unsigned k = LEAVE_SLOTS; k-- > 0;) {
        const unsigned order = LEAVE_SLOTS - 1u - k; /* fills g_leaving[order] */
        const uint16_t slot = join_ok(r, g_leaving[k], 500u);
        const struct world_player_slot *s = &r->slots[slot];
        CHECK(slot == g_leaving[order]);
        CHECK(s->entity_id == next_entity + order);
        CHECK(s->session_id == next_session + order);
        CHECK(s->joined_tick == 500u);
        CHECK(s->spawn_gen == 1u);
        CHECK(s->alive);
        CHECK(s->hp == WORLD_ROSTER_MAX_HP);
        CHECK(world_roster_find_session(r, old_session[k], ep_of(g_leaving[k])) == NULL);
    }
    CHECK(r->active_count == 256u);
    CHECK(r->team_red_count == 128u);
    CHECK(r->team_blue_count == 128u);
    for (unsigned word = 0; word < MASK_WORDS; ++word) CHECK(r->active_mask[word] == UINT64_MAX);
    check_no_reissued_ids(r, old_entity, old_session);
}

/* 5. Leave clears the slot, its mask bit and the counts; rejoin is a fresh
 * player with fresh monotonic ids. */
static void test_leave_and_rejoin(struct world_roster *r)
{
    uint64_t expected_mask[MASK_WORDS] = {UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX};
    uint32_t old_entity[LEAVE_SLOTS];
    uint64_t old_session[LEAVE_SLOTS];
    for (unsigned i = 0; i < LEAVE_SLOTS; ++i) {
        const uint16_t slot = g_leaving[i];
        uint32_t entity_id = 0u;
        old_entity[i] = r->slots[slot].entity_id;
        old_session[i] = r->slots[slot].session_id;
        CHECK(world_roster_leave(r, slot, &entity_id));
        CHECK(entity_id == old_entity[i]);
        CHECK(world_roster_leave(r, slot, &entity_id) == false); /* already free */
        CHECK(entity_id == old_entity[i]); /* nothing written on failure */
        expected_mask[slot >> 6] &= ~((uint64_t)1 << (slot & 63u));
        CHECK(world_roster_find_session(r, old_session[i], ep_of(slot)) == NULL);
    }
    CHECK(r->active_count == PLAYERS - LEAVE_SLOTS);
    for (unsigned word = 0; word < MASK_WORDS; ++word) CHECK(r->active_mask[word] == expected_mask[word]);
    for (unsigned i = 0; i < LEAVE_SLOTS; ++i) CHECK(slot_zeroed(r, g_leaving[i]));
    CHECK(r->team_red_count == 124u); /* four of the departed were RED, five BLUE */
    CHECK(r->team_blue_count == 123u);
    CHECK(world_roster_touch(r, g_leaving[0], 500u) == false);
    rejoin_all(r, old_entity, old_session);
}

/* 6. Eviction exactly WORLD_ROSTER_TIMEOUT_TICKS after the last packet. */
static void test_timeout_eviction(struct world_roster *r)
{
    world_roster_init(r, 7u);
    join_ok(r, 0, 1000u);
    join_ok(r, 1, 1100u);
    join_ok(r, 2, 1200u);
    uint32_t evicted[4] = {0xDEADBEEFu, 0xDEADBEEFu, 0xDEADBEEFu, 0xDEADBEEFu};
    CHECK(WORLD_ROSTER_TIMEOUT_TICKS == 300u);
    /* one tick short of the timeout nobody is stale */
    CHECK(world_roster_expire_timeouts(r, 1299u, evicted, 4u) == 0u);
    CHECK(evicted[0] == 0xDEADBEEFu);
    /* exactly 300 ticks after its last packet slot 0 goes, lowest slot first */
    CHECK(world_roster_expire_timeouts(r, 1300u, evicted, 4u) == 1u);
    CHECK(evicted[0] == 1u); /* slot 0 held entity 1 */
    CHECK(evicted[1] == 0xDEADBEEFu);
    CHECK(r->active_count == 2u);
    CHECK(r->active_mask[0] == 0x6u);
    CHECK(slot_zeroed(r, 0));
    CHECK(world_roster_find_session(r, 1u, ep_of(0)) == NULL);
    /* a packet from slot 1 restarts its clock; slot 2 keeps its join time */
    CHECK(world_roster_touch(r, 1, 1300u));
    CHECK(world_roster_expire_timeouts(r, 1400u, evicted, 4u) == 0u);
    CHECK(world_roster_expire_timeouts(r, 1499u, evicted, 4u) == 0u);
    CHECK(world_roster_expire_timeouts(r, 1500u, evicted, 4u) == 1u); /* slot 2: 1500 - 1200 */
    CHECK(evicted[0] == 3u);
    CHECK(r->active_mask[0] == 0x2u);
    CHECK(world_roster_expire_timeouts(r, 1599u, evicted, 4u) == 0u);
    CHECK(world_roster_expire_timeouts(r, 1600u, evicted, 4u) == 1u); /* slot 1: 1600 - 1300 */
    CHECK(evicted[0] == 2u);
    CHECK(r->active_count == 0u);
    CHECK(r->active_mask[0] == 0u);
    CHECK(r->team_red_count == 0u);
    CHECK(r->team_blue_count == 0u);
    CHECK(r->next_entity_id == 4u); /* eviction consumes no id */
}

/* 6b. Every stale slot is evicted even when the list has no room for it. */
static void test_timeout_cap(struct world_roster *r)
{
    world_roster_init(r, 7u);
    for (unsigned player = 0; player < 4u; ++player) join_ok(r, player, 50u);
    uint32_t evicted[3] = {0xAu, 0xAu, 0xAu};
    CHECK(world_roster_expire_timeouts(r, 350u, evicted, 2u) == 4u);
    CHECK(evicted[0] == 1u);
    CHECK(evicted[1] == 2u);
    CHECK(evicted[2] == 0xAu); /* past cap: untouched */
    CHECK(r->active_count == 0u);
    for (unsigned slot = 0; slot < 4u; ++slot) CHECK(slot_zeroed(r, slot));
    for (unsigned player = 0; player < 2u; ++player) join_ok(r, player, 50u);
    CHECK(world_roster_expire_timeouts(r, 350u, NULL, 0u) == 2u); /* no list at all */
    CHECK(r->active_count == 0u);
    CHECK(world_roster_expire_timeouts(NULL, 0u, NULL, 0u) == 0u);
}

/* 6c. Death is no exemption: a silent corpse is evicted, a talking player is not. */
static void test_dead_player_times_out(struct world_roster *r)
{
    world_roster_init(r, 7u);
    join_ok(r, 0, 1000u);
    join_ok(r, 1, 1000u);
    CHECK(world_roster_touch(r, 0, 1200u));
    CHECK(world_roster_apply_damage(r, 1, 0, WORLD_ROSTER_MAX_HP, 1200u, NULL));
    CHECK(r->slots[1].alive == false);
    CHECK(world_roster_touch(r, 0, 1500u));
    CHECK(world_roster_expire_timeouts(r, 1500u, NULL, 0u) == 1u); /* the corpse, at 1500 - 1000 */
    CHECK(r->active_count == 1u);
    CHECK(mask_bit(r, 0));
    CHECK(mask_bit(r, 1) == false);
    CHECK(r->team_red_count == 1u);
    CHECK(r->team_blue_count == 0u);
    CHECK(world_roster_apply_damage(r, 1, 0, 10u, 1500u, NULL) == false); /* slot 1 is free now */
}

/* 6d. The same arithmetic across the uint32 tick wrap. */
static void test_timeout_across_wrap(struct world_roster *r)
{
    world_roster_init(r, 7u);
    const uint32_t near_wrap = 0xFFFFFFF0u; /* 16 ticks before the tick wraps */
    join_ok(r, 0, near_wrap);
    join_ok(r, 1, near_wrap + 100u); /* heard at tick 84, after the wrap */
    CHECK(world_roster_expire_timeouts(r, near_wrap + (WORLD_ROSTER_TIMEOUT_TICKS - 1u), NULL, 0u) == 0u);
    CHECK(world_roster_expire_timeouts(r, near_wrap + WORLD_ROSTER_TIMEOUT_TICKS, NULL, 0u) == 1u);
    CHECK(r->active_count == 1u);
    CHECK(r->active_mask[0] == 0x2u);
    CHECK(r->next_entity_id == 3u);
    /* the survivor was heard at near_wrap + 100 and goes 300 ticks later */
    CHECK(world_roster_expire_timeouts(r, near_wrap + 399u, NULL, 0u) == 0u);
    CHECK(world_roster_expire_timeouts(r, near_wrap + 400u, NULL, 0u) == 1u);
    CHECK(r->active_count == 0u);
}

/* 7. Damage, knock-out and respawn after WORLD_ROSTER_RESPAWN_TICKS. */
static void test_damage_ko_respawn(struct world_roster *r)
{
    world_roster_init(r, 7u);
    join_ok(r, 0, 1000u);
    join_ok(r, 1, 1000u);
    bool ko = true;
    CHECK(WORLD_ROSTER_RESPAWN_TICKS == 180u);
    CHECK(WORLD_ROSTER_MAX_HP == 100u);
    /* partial damage: applied, no KO */
    CHECK(world_roster_apply_damage(r, 1, 0, 40u, 1100u, &ko));
    CHECK(ko == false);
    CHECK(r->slots[1].hp == 60u);
    CHECK(world_roster_entity_flags(&r->slots[1]) == 0x00010001u);
    /* both keep talking; overkill clamps at 0 and knocks out exactly once */
    CHECK(world_roster_touch(r, 0, 1200u));
    CHECK(world_roster_touch(r, 1, 1200u));
    CHECK(world_roster_apply_damage(r, 1, 0, 999u, 1200u, &ko));
    CHECK(ko);
    CHECK(r->slots[1].hp == 0u);
    CHECK(r->slots[1].alive == false);
    CHECK(r->slots[1].deaths == 1u);
    CHECK(r->slots[0].kills == 1u);
    CHECK(r->slots[1].respawn_at_tick == 1200u + WORLD_ROSTER_RESPAWN_TICKS);
    CHECK(world_roster_entity_flags(&r->slots[1]) == 0x00010000u); /* dead: no alive bit, same gen */
    /* a corpse takes no damage, grants no credit and leaves *out_ko alone */
    ko = false;
    CHECK(world_roster_apply_damage(r, 1, 0, 10u, 1250u, &ko) == false);
    CHECK(ko == false);
    CHECK(r->slots[0].kills == 1u);
    CHECK(r->slots[1].deaths == 1u);
    /* one tick before the respawn time nothing happens */
    CHECK(world_roster_step_respawns(r, 1379u, NULL, 0u) == 0u);
    CHECK(r->slots[1].alive == false);
    /* at 180 ticks: alive, full HP, next generation, listed lowest first */
    uint16_t revived[2] = {0xFFFFu, 0xFFFFu};
    CHECK(world_roster_step_respawns(r, 1380u, revived, 2u) == 1u);
    CHECK(revived[0] == 1u);
    CHECK(revived[1] == 0xFFFFu);
    CHECK(r->slots[1].alive);
    CHECK(r->slots[1].hp == WORLD_ROSTER_MAX_HP);
    CHECK(r->slots[1].spawn_gen == 2u);
    CHECK(r->slots[1].deaths == 1u); /* a respawn is not a second death */
    CHECK(world_roster_entity_flags(&r->slots[1]) == 0x00020001u);
    /* heard at the KO, it kept its slot: respawn (180) beats timeout (300) */
    CHECK(world_roster_expire_timeouts(r, 1380u, NULL, 0u) == 0u);
    CHECK(r->active_count == 2u);
    /* the living are never revived and a revived slot is not revived twice */
    CHECK(world_roster_step_respawns(r, 1381u, NULL, 0u) == 0u);
    CHECK(r->slots[0].spawn_gen == 1u);
    /* a second death earns a third generation and a second kill */
    CHECK(world_roster_apply_damage(r, 1, 0, WORLD_ROSTER_MAX_HP, 1381u, NULL));
    CHECK(r->slots[1].respawn_at_tick == 1381u + WORLD_ROSTER_RESPAWN_TICKS);
    CHECK(world_roster_step_respawns(r, 1381u + WORLD_ROSTER_RESPAWN_TICKS, NULL, 0u) == 1u);
    CHECK(r->slots[1].spawn_gen == 3u);
    CHECK(r->slots[0].kills == 2u);
    CHECK(r->slots[1].deaths == 2u);
}

/* 7b. Only an occupied attacker other than the target earns a kill. */
static void test_damage_credit_rules(struct world_roster *r)
{
    world_roster_init(r, 7u);
    join_ok(r, 0, 0u);
    join_ok(r, 1, 0u);
    join_ok(r, 2, 0u);
    CHECK(world_roster_apply_damage(r, 0, 0xFFFFu, WORLD_ROSTER_MAX_HP, 10u, NULL)); /* environment */
    CHECK(r->slots[0].deaths == 1u);
    CHECK(world_roster_apply_damage(r, 1, 1u, WORLD_ROSTER_MAX_HP, 10u, NULL)); /* self-inflicted */
    CHECK(r->slots[1].deaths == 1u);
    CHECK(world_roster_apply_damage(r, 2, 3u, WORLD_ROSTER_MAX_HP, 10u, NULL)); /* free attacker */
    CHECK(r->slots[2].deaths == 1u);
    CHECK(r->slots[3].occupied == false);
    CHECK(r->slots[0].kills + r->slots[1].kills + r->slots[2].kills == 0u);
    /* out-of-range, free and NULL targets take nothing */
    CHECK(world_roster_apply_damage(r, 0xFFFFu, 0u, 1u, 10u, NULL) == false);
    CHECK(world_roster_apply_damage(r, 256u, 0u, 1u, 10u, NULL) == false);
    CHECK(world_roster_apply_damage(r, 3u, 0u, 1u, 10u, NULL) == false);
    CHECK(world_roster_apply_damage(NULL, 0u, 1u, 1u, 10u, NULL) == false);
    /* knocked out at tick 10: three corpses revive together at 10 + 180, lowest
     * first, and the list stops at cap */
    const uint32_t due = 10u + WORLD_ROSTER_RESPAWN_TICKS;
    uint16_t revived[2] = {0xFFFFu, 0xFFFFu};
    CHECK(world_roster_step_respawns(r, due - 1u, revived, 2u) == 0u);
    CHECK(revived[0] == 0xFFFFu);
    CHECK(world_roster_step_respawns(r, due, revived, 1u) == 3u);
    CHECK(revived[0] == 0u);
    CHECK(revived[1] == 0xFFFFu);
    for (unsigned slot = 0; slot < 3u; ++slot) {
        CHECK(r->slots[slot].alive);
        CHECK(r->slots[slot].spawn_gen == 2u);
        CHECK(r->slots[slot].hp == WORLD_ROSTER_MAX_HP);
    }
    CHECK(world_roster_step_respawns(NULL, 0u, NULL, 0u) == 0u);
}

/* 7c. spawn_gen wraps 0xFFFF -> 1 (never 0); entity flags pack alive + gen. */
static void test_respawn_generation_wrap(struct world_roster *r)
{
    world_roster_init(r, 7u);
    join_ok(r, 0, 0u);
    const uint32_t due = 1000u + WORLD_ROSTER_RESPAWN_TICKS;
    struct world_player_slot *s = &r->slots[0];
    CHECK(world_roster_entity_flags(NULL) == 0u);
    /* 0xFFFE steps to 0xFFFF: no early wrap, and a corpse keeps its generation */
    s->spawn_gen = 0xFFFEu;
    CHECK(world_roster_apply_damage(r, 0, 0xFFFFu, WORLD_ROSTER_MAX_HP, 1000u, NULL));
    CHECK(world_roster_entity_flags(s) == 0xFFFE0000u);
    CHECK(world_roster_step_respawns(r, due, NULL, 0u) == 1u);
    CHECK(s->spawn_gen == 0xFFFFu);
    CHECK(world_roster_entity_flags(s) == 0xFFFF0001u);
    /* 0xFFFF wraps to 1 */
    CHECK(world_roster_apply_damage(r, 0, 0xFFFFu, WORLD_ROSTER_MAX_HP, 1000u, NULL));
    CHECK(world_roster_entity_flags(s) == 0xFFFF0000u);
    CHECK(world_roster_step_respawns(r, due, NULL, 0u) == 1u);
    CHECK(s->spawn_gen == 1u);
    CHECK(world_roster_entity_flags(s) == 0x00010001u);
    /* and climbs on from there */
    CHECK(world_roster_apply_damage(r, 0, 0xFFFFu, WORLD_ROSTER_MAX_HP, 1000u, NULL));
    CHECK(world_roster_step_respawns(r, due, NULL, 0u) == 1u);
    CHECK(s->spawn_gen == 2u);
}

/* 7d. The respawn due tick itself wraps past 0. */
static void test_respawn_tick_wrap(struct world_roster *r)
{
    world_roster_init(r, 7u);
    const uint32_t near_wrap = 0xFFFFFFF8u; /* 8 ticks before the tick wraps */
    join_ok(r, 0, near_wrap);
    CHECK(world_roster_apply_damage(r, 0, 0xFFFFu, WORLD_ROSTER_MAX_HP, near_wrap, NULL));
    CHECK(r->slots[0].respawn_at_tick == near_wrap + WORLD_ROSTER_RESPAWN_TICKS);
    CHECK(r->slots[0].respawn_at_tick == 172u); /* 180 - 8 */
    CHECK(world_roster_step_respawns(r, 171u, NULL, 0u) == 0u);
    CHECK(r->slots[0].alive == false);
    CHECK(world_roster_step_respawns(r, 172u, NULL, 0u) == 1u);
    CHECK(r->slots[0].alive);
    CHECK(r->slots[0].hp == WORLD_ROSTER_MAX_HP);
    /* still a member: its timeout is near_wrap + 300 = 292 */
    CHECK(world_roster_expire_timeouts(r, 291u, NULL, 0u) == 0u);
    CHECK(world_roster_expire_timeouts(r, 292u, NULL, 0u) == 1u);
}

/* 8. Finite whole metres inside the documented bands, heading straight along X
 * (forward = (sin yaw, 0, cos yaw)). */
static void check_pose_bounds(const float pos[3], float yaw, bool blue)
{
    CHECK(isfinite(pos[0]) && isfinite(pos[1]) && isfinite(pos[2]) && isfinite(yaw));
    CHECK(pos[0] == floorf(pos[0]));
    CHECK(pos[1] == floorf(pos[1]));
    CHECK(pos[2] == floorf(pos[2]));
    CHECK(pos[1] >= 65.f && pos[1] <= 145.f);
    CHECK(pos[2] >= 400.f && pos[2] <= 1245.f);
    CHECK(fabsf(cosf(yaw)) < 0.001f);
    if (blue) {
        CHECK(pos[0] >= 50.f && pos[0] <= 600.f);
        CHECK(sinf(yaw) < -0.99f); /* east side, facing -X */
    } else {
        CHECK(pos[0] >= -600.f && pos[0] <= -50.f);
        CHECK(sinf(yaw) > 0.99f); /* west side, facing +X */
    }
}

static void test_spawn_pose_bounds(void)
{
    for (unsigned slot = 0; slot < PLAYERS; ++slot) {
        for (uint8_t team = WORLD_TEAM_UNASSIGNED; team <= WORLD_TEAM_BLUE; ++team) {
            float pos[3] = {0.f, 0.f, 0.f};
            float yaw = 0.f;
            world_roster_spawn_pose((uint16_t)slot, team, (uint16_t)(slot + 1u), pos, &yaw);
            check_pose_bounds(pos, yaw, team == WORLD_TEAM_BLUE); /* any other team is RED */
        }
    }
}

/* Closest pair among `count` poses; reports its distance in metres. */
static float min_separation(const float pos[][3], unsigned count, unsigned *first, unsigned *second)
{
    float best = INFINITY;
    for (unsigned i = 0; i < count; ++i) {
        for (unsigned j = i + 1u; j < count; ++j) {
            const float dx = pos[i][0] - pos[j][0];
            const float dy = pos[i][1] - pos[j][1];
            const float dz = pos[i][2] - pos[j][2];
            const float dist2 = dx * dx + dy * dy + dz * dz;
            if (dist2 < best) {
                best = dist2;
                *first = i;
                *second = j;
            }
        }
    }
    return sqrtf(best);
}

/* Lay out all 256 slots with the given teams and generations. */
static float separation_of(const uint8_t *teams, const uint16_t *gens, unsigned *first, unsigned *second)
{
    for (unsigned slot = 0; slot < PLAYERS; ++slot) {
        world_roster_spawn_pose((uint16_t)slot, teams[slot], gens[slot], g_pos[slot], &g_yaw[slot]);
    }
    return min_separation(g_pos, PLAYERS, first, second);
}

/* 8b. Pairwise separation across all 256 slots, whatever the team split and
 * the generations. */
static void test_spawn_separation(void)
{
    uint8_t teams[PLAYERS];
    uint16_t gens[PLAYERS];
    unsigned first = 0u;
    unsigned second = 0u;
    /* a full roster as the join order produces it: teams alternate */
    for (unsigned slot = 0; slot < PLAYERS; ++slot) {
        teams[slot] = slot % 2u == 0u ? WORLD_TEAM_RED : WORLD_TEAM_BLUE;
        gens[slot] = 1u;
    }
    float closest = separation_of(teams, gens, &first, &second);
    printf("spawn lattice: closest pair %u/%u at %.1f m (alternating teams)\n", first, second, closest);
    CHECK(closest >= 25.f);
    /* worst case per team: every slot on one side, generations scattered */
    for (uint8_t team = WORLD_TEAM_RED; team <= WORLD_TEAM_BLUE; ++team) {
        for (unsigned slot = 0; slot < PLAYERS; ++slot) {
            teams[slot] = team;
            gens[slot] = (uint16_t)(1u + (slot * 7919u) % 1000u);
        }
        closest = separation_of(teams, gens, &first, &second);
        printf("spawn lattice: closest pair %u/%u at %.1f m (all team %u)\n", first, second, closest, team);
        CHECK(closest >= 25.f);
    }
}

/* 8c. Deterministic, identical on every host; slot_index is taken modulo 256;
 * NULL outputs are skipped. */
static void test_spawn_pose_determinism(void)
{
    float a[3];
    float b[3];
    float yaw_a = 0.f;
    float yaw_b = 0.f;
    for (unsigned slot = 0; slot < PLAYERS; slot += 5u) {
        world_roster_spawn_pose((uint16_t)slot, WORLD_TEAM_BLUE, (uint16_t)(slot * 3u), a, &yaw_a);
        world_roster_spawn_pose((uint16_t)slot, WORLD_TEAM_BLUE, (uint16_t)(slot * 3u), b, &yaw_b);
        CHECK(memcmp(a, b, sizeof a) == 0);
        CHECK(yaw_a == yaw_b);
        world_roster_spawn_pose((uint16_t)(slot + PLAYERS), WORLD_TEAM_BLUE, (uint16_t)(slot * 3u), b, &yaw_b);
        CHECK(memcmp(a, b, sizeof a) == 0);
        CHECK(yaw_a == yaw_b);
    }
    float pos[3] = {1.f, 2.f, 3.f};
    float yaw = 4.f;
    world_roster_spawn_pose(1u, WORLD_TEAM_RED, 1u, NULL, &yaw);
    CHECK(pos[0] == 1.f);
    CHECK(yaw != 4.f);
    yaw = 4.f;
    world_roster_spawn_pose(1u, WORLD_TEAM_RED, 1u, pos, NULL);
    CHECK(pos[0] != 1.f);
    CHECK(yaw == 4.f);
    world_roster_spawn_pose(1u, WORLD_TEAM_RED, 1u, NULL, NULL);
}

/* 8d. The generation only jitters inside the slot's cell (+-5 m x, +-10 m z)
 * and picks the altitude, and the jitter is really used. */
static void test_spawn_generation_jitter(void)
{
    for (unsigned slot = 0; slot < PLAYERS; slot += 17u) {
        float pos[3] = {0.f, 0.f, 0.f};
        float yaw = 0.f;
        world_roster_spawn_pose((uint16_t)slot, WORLD_TEAM_RED, 1u, pos, &yaw);
        float min_x = pos[0], max_x = pos[0];
        float min_y = pos[1], max_y = pos[1];
        float min_z = pos[2], max_z = pos[2];
        for (unsigned gen = 2u; gen <= 600u; ++gen) {
            world_roster_spawn_pose((uint16_t)slot, WORLD_TEAM_RED, (uint16_t)gen, pos, &yaw);
            min_x = fminf(min_x, pos[0]);
            max_x = fmaxf(max_x, pos[0]);
            min_y = fminf(min_y, pos[1]);
            max_y = fmaxf(max_y, pos[1]);
            min_z = fminf(min_z, pos[2]);
            max_z = fmaxf(max_z, pos[2]);
        }
        CHECK(max_x - min_x <= 10.f);
        CHECK(max_z - min_z <= 20.f);
        CHECK(max_y - min_y <= 80.f);
        CHECK(max_x > min_x);
        CHECK(max_y > min_y);
        CHECK(max_z > min_z);
    }
}

/* Bad arguments and a fresh roster. */
static void test_bad_args(struct world_roster *r)
{
    world_roster_init(r, 7u);
    for (unsigned word = 0; word < MASK_WORDS; ++word) CHECK(r->active_mask[word] == 0u);
    for (unsigned slot = 0; slot < PLAYERS; ++slot) CHECK(slot_zeroed(r, slot));
    CHECK(r->world_epoch == 7u);
    CHECK(r->next_entity_id == 1u);
    CHECK(r->next_session_id == 1u);
    uint16_t slot = 0x1234u;
    struct world_endpoint ep = ep_of(0);
    ep.port = 0u;
    CHECK(world_roster_join(r, ep, 1u, 0u, &slot) == WORLD_ROSTER_BAD_ARG);
    ep = ep_of(0);
    memset(ep.ipv4, 0, sizeof ep.ipv4);
    CHECK(world_roster_join(r, ep, 1u, 0u, &slot) == WORLD_ROSTER_BAD_ARG);
    CHECK(world_roster_join(NULL, ep_of(0), 1u, 0u, &slot) == WORLD_ROSTER_BAD_ARG);
    CHECK(world_roster_join(r, ep_of(0), 1u, 0u, NULL) == WORLD_ROSTER_BAD_ARG);
    CHECK(slot == 0x1234u);
    CHECK(r->active_count == 0u);
    /* leave and touch reject free, out-of-range and NULL without writing */
    uint32_t entity_id = 0x12345678u;
    CHECK(world_roster_leave(r, 0u, &entity_id) == false);
    CHECK(world_roster_leave(r, 0xFFFFu, &entity_id) == false);
    CHECK(world_roster_leave(NULL, 0u, &entity_id) == false);
    CHECK(entity_id == 0x12345678u);
    CHECK(world_roster_touch(r, 0u, 0u) == false);
    CHECK(world_roster_touch(r, 256u, 0u) == false);
    CHECK(world_roster_touch(NULL, 0u, 0u) == false);
    /* re-init empties the roster and restarts both id counters */
    join_ok(r, 0, 0u);
    world_roster_init(r, 9u);
    CHECK(r->world_epoch == 9u);
    CHECK(r->active_count == 0u);
    CHECK(r->next_entity_id == 1u);
    CHECK(r->next_session_id == 1u);
    CHECK(slot_zeroed(r, 0));
    world_roster_init(NULL, 1u); /* ignored */
}

int main(void)
{
    static struct world_roster r;
    test_bad_args(&r);
    test_fill_all_slots(&r);
    test_full_roster(&r);
    test_duplicate_join(&r);
    test_spoofed_endpoint(&r);
    test_leave_and_rejoin(&r);
    test_timeout_eviction(&r);
    test_timeout_cap(&r);
    test_dead_player_times_out(&r);
    test_timeout_across_wrap(&r);
    test_damage_ko_respawn(&r);
    test_damage_credit_rules(&r);
    test_respawn_generation_wrap(&r);
    test_respawn_tick_wrap(&r);
    test_spawn_pose_bounds();
    test_spawn_separation();
    test_spawn_pose_determinism();
    test_spawn_generation_jitter();
    if (g_failures > 0) {
        fprintf(stderr, "test_world_roster: %d failures\n", g_failures);
        return 1;
    }
    puts("test_world_roster: PASS");
    return 0;
}

