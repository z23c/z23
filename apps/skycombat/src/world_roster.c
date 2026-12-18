/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
/* Purpose: authoritative 256-player lifecycle and roster: idempotent join,
 * endpoint-bound sessions, liveness eviction, damage, respawn and spawn poses.
 * Fixed storage only; nothing here allocates. */
#include "sky_combat/world_roster.h"

#include <string.h>

_Static_assert(WORLD_ROSTER_MAX_PLAYERS == 4u * 64u, "active_mask must hold one bit per slot");

#define MASK_WORDS 4u /* uint64_t words in active_mask */

/* ---------------------------------------------------------------- occupancy */

static bool mask_test(const struct world_roster *r, uint16_t slot)
{
    return (r->active_mask[slot >> 6] >> (slot & 63u)) & 1u;
}

static void mask_set(struct world_roster *r, uint16_t slot)
{
    r->active_mask[slot >> 6] |= (uint64_t)1 << (slot & 63u);
}

static void mask_clear(struct world_roster *r, uint16_t slot)
{
    r->active_mask[slot >> 6] &= ~((uint64_t)1 << (slot & 63u));
}

/* Index of the lowest set bit of a nonzero word, found by halving: no builtin,
 * the same result on every host. */
static unsigned low_bit(uint64_t v)
{
    unsigned n = 0;
    if (!(v & 0xffffffffu)) { n += 32; v >>= 32; }
    if (!(v & 0xffffu)) { n += 16; v >>= 16; }
    if (!(v & 0xffu)) { n += 8; v >>= 8; }
    if (!(v & 0xfu)) { n += 4; v >>= 4; }
    if (!(v & 0x3u)) { n += 2; v >>= 2; }
    if (!(v & 0x1u)) ++n;
    return n;
}

/* Lowest free slot, or -1 when the roster is full. */
static int lowest_free_slot(const struct world_roster *r)
{
    for (unsigned word = 0; word < MASK_WORDS; ++word) {
        uint64_t free_bits = ~r->active_mask[word];
        if (free_bits) return (int)(word * 64u + low_bit(free_bits));
    }
    return -1;
}

static bool slot_occupied(const struct world_roster *r, uint16_t slot)
{
    return r && slot < WORLD_ROSTER_MAX_PLAYERS && mask_test(r, slot);
}

/* --------------------------------------------------------------- endpoints */

static bool endpoint_equal(struct world_endpoint a, struct world_endpoint b)
{
    return a.port == b.port && memcmp(a.ipv4, b.ipv4, sizeof a.ipv4) == 0;
}

/* A peer needs a nonzero address and a nonzero UDP port to be addressable. */
static bool endpoint_usable(struct world_endpoint ep)
{
    unsigned octets = (unsigned)ep.ipv4[0] | ep.ipv4[1] | ep.ipv4[2] | ep.ipv4[3];
    return ep.port != 0u && octets != 0u;
}

/* Lowest occupied slot holding (ep, client_nonce), or -1. */
static int find_join(const struct world_roster *r, struct world_endpoint ep, uint64_t client_nonce)
{
    for (uint16_t slot = 0; slot < WORLD_ROSTER_MAX_PLAYERS; ++slot) {
        const struct world_player_slot *s = &r->slots[slot];
        if (mask_test(r, slot) && s->client_nonce == client_nonce && endpoint_equal(s->ep, ep))
            return (int)slot;
    }
    return -1;
}

/* --------------------------------------------------------------------- ids */

/* Monotonic ids; zero is never issued and marks an exhausted epoch so no
 * departed or live id can ever be reissued within the same world_epoch. */
static uint32_t take_entity_id(struct world_roster *r)
{
    uint32_t id = r->next_entity_id;
    r->next_entity_id = id + 1u;
    return id;
}

static uint64_t take_session_id(struct world_roster *r)
{
    uint64_t id = r->next_session_id;
    r->next_session_id = id + 1u;
    return id;
}

/* ------------------------------------------------------------------ teams */

/* delta is added modulo 2^32, so -1 subtracts one. */
static void count_team(struct world_roster *r, uint8_t team, int delta)
{
    if (team == WORLD_TEAM_RED) r->team_red_count += (uint32_t)delta;
    else if (team == WORLD_TEAM_BLUE) r->team_blue_count += (uint32_t)delta;
}

/* The smaller team; a tie goes to RED. Leaves may unbalance the teams until
 * the next joins refill the smaller one. */
static uint8_t pick_team(const struct world_roster *r)
{
    return (uint8_t)(r->team_red_count <= r->team_blue_count ? WORLD_TEAM_RED : WORLD_TEAM_BLUE);
}

/* ----------------------------------------------------------------- slots */

static void admit(struct world_roster *r, uint16_t slot, struct world_endpoint ep,
                  uint64_t client_nonce, uint32_t now_tick)
{
    struct world_player_slot *s = &r->slots[slot];
    *s = (struct world_player_slot){0};
    s->occupied = true;
    s->alive = true;
    s->slot_index = slot;
    s->spawn_gen = 1u;
    s->team = pick_team(r);
    s->hp = (uint16_t)WORLD_ROSTER_MAX_HP;
    s->entity_id = take_entity_id(r);
    s->session_id = take_session_id(r);
    s->client_nonce = client_nonce;
    s->ep = ep;
    s->joined_tick = now_tick;
    s->last_heard_tick = now_tick;
    mask_set(r, slot);
    ++r->active_count;
    count_team(r, s->team, 1);
}

static void release(struct world_roster *r, uint16_t slot)
{
    count_team(r, r->slots[slot].team, -1);
    r->slots[slot] = (struct world_player_slot){0};
    mask_clear(r, slot);
    --r->active_count;
}

/* --------------------------------------------------------------- lifecycle */

void world_roster_init(struct world_roster *r, uint32_t world_epoch)
{
    if (!r) return;
    memset(r, 0, sizeof *r);
    r->world_epoch = world_epoch;
    r->next_entity_id = 1u;
    r->next_session_id = 1u;
}

enum world_roster_status world_roster_join(struct world_roster *r, struct world_endpoint ep,
                                           uint64_t client_nonce, uint32_t now_tick,
                                           uint16_t *out_slot)
{
    if (!r || !out_slot || !endpoint_usable(ep)) return WORLD_ROSTER_BAD_ARG;
    int existing = find_join(r, ep, client_nonce);
    if (existing >= 0) {
        *out_slot = (uint16_t)existing;
        return WORLD_ROSTER_DUPLICATE;
    }
    if (r->next_entity_id == 0u || r->next_session_id == 0u) return WORLD_ROSTER_FULL;
    int slot = lowest_free_slot(r);
    if (slot < 0) return WORLD_ROSTER_FULL;
    ep.pad = 0u;
    admit(r, (uint16_t)slot, ep, client_nonce, now_tick);
    *out_slot = (uint16_t)slot;
    return WORLD_ROSTER_OK;
}

struct world_player_slot *world_roster_find_session(struct world_roster *r, uint64_t session_id,
                                                    struct world_endpoint ep)
{
    if (!r || session_id == 0u) return NULL;
    for (uint16_t slot = 0; slot < WORLD_ROSTER_MAX_PLAYERS; ++slot) {
        struct world_player_slot *s = &r->slots[slot];
        if (mask_test(r, slot) && s->session_id == session_id && endpoint_equal(s->ep, ep))
            return s;
    }
    return NULL;
}

bool world_roster_touch(struct world_roster *r, uint16_t slot, uint32_t now_tick)
{
    if (!slot_occupied(r, slot)) return false;
    r->slots[slot].last_heard_tick = now_tick;
    return true;
}

bool world_roster_leave(struct world_roster *r, uint16_t slot, uint32_t *out_entity_id)
{
    if (!slot_occupied(r, slot)) return false;
    if (out_entity_id) *out_entity_id = r->slots[slot].entity_id;
    release(r, slot);
    return true;
}

static bool timed_out(const struct world_player_slot *s, uint32_t now_tick)
{
    return now_tick - s->last_heard_tick >= WORLD_ROSTER_TIMEOUT_TICKS;
}

size_t world_roster_expire_timeouts(struct world_roster *r, uint32_t now_tick,
                                    uint32_t *evicted_entity_ids, size_t cap)
{
    size_t evicted = 0;
    if (!r) return 0;
    for (uint16_t slot = 0; slot < WORLD_ROSTER_MAX_PLAYERS; ++slot) {
        if (!mask_test(r, slot) || !timed_out(&r->slots[slot], now_tick)) continue;
        if (evicted_entity_ids && evicted < cap) evicted_entity_ids[evicted] = r->slots[slot].entity_id;
        release(r, slot);
        ++evicted;
    }
    return evicted;
}

/* ----------------------------------------------------------------- combat */

static bool earns_credit(const struct world_roster *r, uint16_t attacker_slot, uint16_t target_slot)
{
    return slot_occupied(r, attacker_slot) && attacker_slot != target_slot;
}

static void knock_out(struct world_roster *r, uint16_t target_slot, uint16_t attacker_slot,
                      uint32_t now_tick)
{
    struct world_player_slot *target = &r->slots[target_slot];
    target->alive = false;
    ++target->deaths;
    target->respawn_at_tick = now_tick + WORLD_ROSTER_RESPAWN_TICKS;
    if (earns_credit(r, attacker_slot, target_slot)) ++r->slots[attacker_slot].kills;
}

bool world_roster_apply_damage(struct world_roster *r, uint16_t target_slot, uint16_t attacker_slot,
                               uint16_t dmg, uint32_t now_tick, bool *out_ko)
{
    if (!slot_occupied(r, target_slot)) return false;
    struct world_player_slot *target = &r->slots[target_slot];
    if (!target->alive) return false;
    target->hp = (uint16_t)(target->hp > dmg ? target->hp - dmg : 0);
    if (target->hp == 0u) knock_out(r, target_slot, attacker_slot, now_tick);
    if (out_ko) *out_ko = target->hp == 0u;
    return true;
}

/* now_tick is at or past respawn_at_tick in modular 32-bit time. */
static bool respawn_due(const struct world_player_slot *s, uint32_t now_tick)
{
    return !s->alive && now_tick - s->respawn_at_tick < 0x80000000u;
}

static void revive(struct world_player_slot *s)
{
    s->alive = true;
    s->hp = (uint16_t)WORLD_ROSTER_MAX_HP;
    s->spawn_gen = (uint16_t)(s->spawn_gen == UINT16_MAX ? 1u : s->spawn_gen + 1u);
}

size_t world_roster_step_respawns(struct world_roster *r, uint32_t now_tick,
                                  uint16_t *respawned_slots, size_t cap)
{
    size_t revived = 0;
    if (!r) return 0;
    for (uint16_t slot = 0; slot < WORLD_ROSTER_MAX_PLAYERS; ++slot) {
        if (!mask_test(r, slot) || !respawn_due(&r->slots[slot], now_tick)) continue;
        if (respawned_slots && revived < cap) respawned_slots[revived] = slot;
        revive(&r->slots[slot]);
        ++revived;
    }
    return revived;
}

uint32_t world_roster_entity_flags(const struct world_player_slot *s)
{
    if (!s) return 0u;
    return ((uint32_t)s->spawn_gen << 16) | (s->alive ? 1u : 0u);
}

/* ------------------------------------------------------------ spawn lattice
 *
 * Whole metres, so every host computes bit-identical floats. A slot owns one
 * cell of a 16 x 16 lattice on its team's side; its generation only jitters
 * inside that cell and picks the altitude, so two occupied slots can never
 * share a position whatever their generations:
 *
 *   z = 1245   +-----------+           +-----------+
 *               |    RED    |   100 m   |   BLUE    |
 *   x = -600    | -600..-50 |   gap     |  50..600  |    x = 600
 *   z = 400     +-----------+           +-----------+
 *               faces +X                faces -X
 *
 * Cell pitch is 36 m in x and 55 m in z; jitter is +-5 m in x and +-10 m in z,
 * which leaves at least 26 m between any two slots of a team. The altitude
 * band 65..145 clears the Redshift terrain (at most 32 m), the river (0.07 m)
 * and the village church spires (under 48 m on flat village ground). */
#define SPAWN_GRID 16
#define SPAWN_X_EDGE 595
#define SPAWN_X_STEP 36
#define SPAWN_Z_BASE 410
#define SPAWN_Z_STEP 55
#define SPAWN_Y_BASE 65
#define SPAWN_HALF_PI 1.57079637f /* (float)(pi / 2): the yaw of a +X heading */

struct spawn_jitter {
    int x; /* -5..5 */
    int y; /* 0..80 */
    int z; /* -10..10 */
};

/* avalanche mix: decorrelates neighbouring slots and generations */
static uint32_t mix32(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

static struct spawn_jitter spawn_jitter(uint16_t slot_index, uint8_t team, uint16_t spawn_gen)
{
    uint32_t key = (uint32_t)(uint8_t)slot_index ^ ((uint32_t)spawn_gen << 8) ^ ((uint32_t)(team & 3u) << 24);
    uint32_t bits = mix32(key);
    return (struct spawn_jitter){
        (int)(bits % 11u) - 5,
        (int)(bits / 231u % 81u),
        (int)(bits / 11u % 21u) - 10,
    };
}

/* West side before jitter: -595, -559, ... -55; BLUE mirrors it east. */
static int spawn_x(uint8_t cell, uint8_t team, int jitter)
{
    int west = SPAWN_X_STEP * (cell % SPAWN_GRID) - SPAWN_X_EDGE;
    return (team == WORLD_TEAM_BLUE ? -west : west) + jitter;
}

/* 410, 465, ... 1235 before jitter. */
static int spawn_z(uint8_t cell, int jitter)
{
    return SPAWN_Z_BASE + SPAWN_Z_STEP * (cell / SPAWN_GRID) + jitter;
}

void world_roster_spawn_pose(uint16_t slot_index, uint8_t team, uint16_t spawn_gen,
                             float out_pos[3], float *out_yaw)
{
    struct spawn_jitter j = spawn_jitter(slot_index, team, spawn_gen);
    uint8_t cell = (uint8_t)slot_index;
    if (out_pos) {
        out_pos[0] = (float)spawn_x(cell, team, j.x);
        out_pos[1] = (float)(SPAWN_Y_BASE + j.y);
        out_pos[2] = (float)spawn_z(cell, j.z);
    }
    if (out_yaw) *out_yaw = team == WORLD_TEAM_BLUE ? -SPAWN_HALF_PI : SPAWN_HALF_PI;
}
