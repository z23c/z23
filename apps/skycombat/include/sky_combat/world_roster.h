/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
/* Purpose: authoritative 256-player lifecycle and roster for the Sky Combat
 * world server: idempotent join, endpoint-bound sessions, liveness eviction,
 * damage, respawn and deterministic Redshift spawn poses.
 *
 * Every operation works on the caller's fixed storage (about 20 KiB) and never
 * allocates, locks or logs, so each is safe on the 60 Hz hot path. Ticks are
 * 32-bit and compared modulo 2^32. One server tick owns a roster at a time:
 * nothing here is thread-safe. The transport owns rate limiting; the roster
 * admits one slot per distinct (endpoint, client_nonce). */
#ifndef SKY_COMBAT_WORLD_ROSTER_H
#define SKY_COMBAT_WORLD_ROSTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define WORLD_ROSTER_MAX_PLAYERS 256u
#define WORLD_ROSTER_TIMEOUT_TICKS 300u /* 5 s at 60 Hz without a packet */
#define WORLD_ROSTER_RESPAWN_TICKS 180u /* 3 s at 60 Hz between KO and respawn */
#define WORLD_ROSTER_MAX_HP 100u

#define WORLD_TEAM_UNASSIGNED 0u
#define WORLD_TEAM_RED 1u
#define WORLD_TEAM_BLUE 2u

/* Wire identity of one UDP peer: IPv4 address and source port. `pad` only
 * aligns the struct to 8 bytes: comparisons ignore it and join stores 0. */
struct world_endpoint {
    uint8_t ipv4[4];
    uint16_t port;
    uint16_t pad;
};

/* One player's authoritative state. An occupied slot is exactly a set bit in
 * world_roster.active_mask; every field of a free slot is zero. */
struct world_player_slot {
    bool occupied;            /* mirrors active_mask bit slot_index */
    bool alive;               /* false from KO until respawn */
    uint16_t slot_index;      /* 0..255: equals its index in slots[] */
    uint16_t spawn_gen;       /* nonzero, +1 per spawn; entity flags bits 16..31 */
    uint8_t team;             /* WORLD_TEAM_RED or WORLD_TEAM_BLUE */
    uint16_t hp;              /* 0 exactly while !alive */
    uint32_t entity_id;       /* monotonic, nonzero; a departed id is never reissued */
    uint64_t session_id;      /* monotonic, nonzero; a departed id is never reissued */
    uint64_t client_nonce;    /* with ep, the idempotency key of a JOIN retry */
    struct world_endpoint ep; /* the only endpoint this session is valid from */
    uint32_t joined_tick;
    uint32_t last_heard_tick; /* liveness: eviction compares now_tick - this */
    uint32_t respawn_at_tick; /* meaningful while !alive */
    uint32_t score;
    uint32_t kills;
    uint32_t deaths;
    uint32_t rings_cleared;
};

/* Fixed-size table: keep it in static storage or inside the world struct. */
struct world_roster {
    uint32_t world_epoch;
    uint32_t next_entity_id;  /* starts at 1; 0 is never issued */
    uint64_t next_session_id; /* starts at 1; 0 is never issued */
    uint32_t active_count;
    uint32_t team_red_count;
    uint32_t team_blue_count;
    uint64_t active_mask[4];  /* 256-bit occupancy bitmap: bit i == slots[i] occupied */
    struct world_player_slot slots[WORLD_ROSTER_MAX_PLAYERS];
};

_Static_assert(WORLD_ROSTER_MAX_PLAYERS == 4u * 64u, "active_mask must hold one bit per slot");
_Static_assert(WORLD_ROSTER_MAX_PLAYERS - 1u <= UINT16_MAX, "slot_index addresses every slot");
_Static_assert(WORLD_ROSTER_MAX_HP <= UINT16_MAX, "hp holds a full-health player");
_Static_assert(WORLD_ROSTER_RESPAWN_TICKS < WORLD_ROSTER_TIMEOUT_TICKS,
               "a silent player respawns before it can be evicted");
_Static_assert(sizeof(struct world_roster) <= 32768u, "a roster must fit fixed storage");

enum world_roster_status {
    WORLD_ROSTER_OK = 0,
    WORLD_ROSTER_DUPLICATE,     /* (ep, client_nonce) already holds an active slot */
    WORLD_ROSTER_FULL,          /* all WORLD_ROSTER_MAX_PLAYERS slots are occupied */
    WORLD_ROSTER_NOT_FOUND,     /* no occupied slot holds the session (transport code) */
    WORLD_ROSTER_BAD_ARG,       /* NULL roster or output, zero port or zero address */
    WORLD_ROSTER_STALE_ENDPOINT /* the session exists but belongs to another endpoint */
};

/* Reset to an empty roster for a new world: every slot, count and mask bit is
 * cleared and both id counters restart at 1. NULL is ignored. */
void world_roster_init(struct world_roster *r, uint32_t world_epoch);

/* Admit a peer. An occupied slot holding the same (ep, client_nonce) is an
 * idempotent JOIN retry: returns WORLD_ROSTER_DUPLICATE with that slot in
 * *out_slot and writes nothing else (credit it with world_roster_touch).
 * Otherwise the lowest free slot is filled: smaller team (ties go to RED),
 * alive at full HP, spawn_gen 1, fresh entity and session ids, joined and
 * heard at now_tick. Returns WORLD_ROSTER_OK with the slot, or
 * WORLD_ROSTER_FULL with nothing written. BAD_ARG: NULL r or out_slot, a zero
 * port or an all-zero address. On failure *out_slot is left unmodified. */
enum world_roster_status world_roster_join(struct world_roster *r, struct world_endpoint ep,
                                           uint64_t client_nonce, uint32_t now_tick,
                                           uint16_t *out_slot);

/* Returns the occupied slot bound to session_id when the packet arrived from
 * exactly that endpoint (IPv4 and port; pad ignored), else NULL. A session id
 * replayed from any other address or port never matches. Lookup only: it does
 * not credit liveness, so call world_roster_touch for an accepted packet. */
struct world_player_slot *world_roster_find_session(struct world_roster *r, uint64_t session_id,
                                                    struct world_endpoint ep);

/* Records a packet from an occupied slot (dead players too): last_heard_tick =
 * now_tick. false, writing nothing, for a NULL roster, an out-of-range slot or
 * a free slot. */
bool world_roster_touch(struct world_roster *r, uint16_t slot, uint32_t now_tick);

/* Disconnects an occupied slot: *out_entity_id (when given) receives its
 * entity id, then the slot is cleared, its mask bit cleared and the active and
 * team counts decremented. Its entity and session ids are never issued again.
 * false for a NULL roster, an out-of-range or a free slot; *out_entity_id is
 * then left unmodified. */
bool world_roster_leave(struct world_roster *r, uint16_t slot, uint32_t *out_entity_id);

/* Evicts every occupied slot with now_tick - last_heard_tick >=
 * WORLD_ROSTER_TIMEOUT_TICKS (modular difference), exactly as
 * world_roster_leave does, whether or not the player is alive. Writes the
 * evicted entity ids, lowest slot first, up to `cap` entries when
 * evicted_entity_ids is non-NULL; every stale slot is evicted regardless.
 * Returns the number evicted. */
size_t world_roster_expire_timeouts(struct world_roster *r, uint32_t now_tick,
                                    uint32_t *evicted_entity_ids, size_t cap);

/* Applies dmg to an occupied, living target. When HP reaches 0 the target is
 * knocked out: alive = false, deaths++, respawn_at_tick = now_tick +
 * WORLD_ROSTER_RESPAWN_TICKS, and an occupied attacker other than the target
 * earns kills++. Returns true once the damage is applied, with *out_ko (when
 * given) telling whether this call knocked the target out. Returns false and
 * writes nothing for a NULL roster, an out-of-range or free target, or a
 * target that is already dead. An out-of-range or free attacker slot (for
 * example 0xFFFF, environmental damage) earns no credit. */
bool world_roster_apply_damage(struct world_roster *r, uint16_t target_slot,
                               uint16_t attacker_slot, uint16_t dmg, uint32_t now_tick,
                               bool *out_ko);

/* Revives every occupied dead slot whose respawn time has arrived (wrap-safe
 * now_tick >= respawn_at_tick): alive = true, HP restored, spawn_gen + 1
 * (0xFFFF wraps to 1). Writes the revived slot indices, lowest first, up to
 * `cap` entries when respawned_slots is non-NULL; every due slot is revived
 * regardless. Returns the number revived. */
size_t world_roster_step_respawns(struct world_roster *r, uint32_t now_tick,
                                  uint16_t *respawned_slots, size_t cap);

/* Network word for an entity: bit 0 = alive, bits 16..31 = spawn_gen, the rest
 * zero. 0 for NULL. */
uint32_t world_roster_entity_flags(const struct world_player_slot *s);

/* Deterministic pose for a spawn. RED takes the west side (x in [-600, -50])
 * facing +X; BLUE the east side (x in [50, 600]) facing -X; both at y in
 * [65, 145] and z in [400, 1245], so the teams start at least 100 m apart.
 * The slot fixes a 36 m x 55 m lattice cell and the generation only jitters
 * inside it (+-5 m x, +-10 m z) and picks the altitude: two occupied slots of
 * a team stay at least 26 m apart whatever their generations. Positions are
 * whole metres, hence exact and identical on every host. Yaw follows the
 * Redshift flight convention forward = (sin yaw, 0, cos yaw). slot_index is
 * taken modulo 256 and any team other than BLUE spawns on the RED side.
 * NULL outputs are skipped. */
void world_roster_spawn_pose(uint16_t slot_index, uint8_t team, uint16_t spawn_gen,
                             float out_pos[3], float *out_yaw);

#endif /* SKY_COMBAT_WORLD_ROSTER_H */
