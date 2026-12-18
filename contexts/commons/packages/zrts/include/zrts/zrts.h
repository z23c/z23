/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZRTS_H
#define ZRTS_H
#include <stddef.h>
#include <stdint.h>

enum {
    ZRTS_MAX = 16384,
    ZRTS_SIDE = 64,
    ZRTS_CELLS = 4096,
    ZRTS_SCALE = 256,
    ZRTS_BUCKET = 16,
    ZRTS_PACKET_MAX = 52 + ZRTS_MAX * 56
};
enum zrts_order { ZRTS_IDLE, ZRTS_MOVE, ZRTS_ATTACK, ZRTS_SPAWN };
struct zrts_command {
    uint32_t tick, order, actor, target, cell, team, unit_type;
};
struct zrts_world {
    uint32_t tick, rng, gold[2], used, alive;
    uint8_t blocked[ZRTS_CELLS];
    uint32_t generation[ZRTS_MAX], x[ZRTS_MAX], y[ZRTS_MAX];
    int32_t vx[ZRTS_MAX], vy[ZRTS_MAX];
    uint32_t target[ZRTS_MAX], team[ZRTS_MAX], hp[ZRTS_MAX], cooldown[ZRTS_MAX],
        unit_type[ZRTS_MAX], state[ZRTS_MAX], goal[ZRTS_MAX], waypoint[ZRTS_MAX];
    /* Derived scratch, excluded from the wire format. */
    uint16_t count[ZRTS_CELLS], bucket[ZRTS_CELLS][ZRTS_BUCKET];
    uint32_t damage[ZRTS_MAX];
};
void zrts_init(struct zrts_world *w, uint32_t seed);
uint32_t zrts_spawn(struct zrts_world *w, uint32_t cell, uint32_t team, uint32_t type);
bool zrts_live(const struct zrts_world *w, uint32_t handle);
/* Rebuild before external nearest queries after any world mutation. */
void zrts_index(struct zrts_world *w);
uint32_t zrts_nearest(const struct zrts_world *w, uint32_t actor, uint32_t radius);
bool zrts_next(const struct zrts_world *w, uint32_t start, uint32_t goal, uint32_t *next);
bool zrts_command(struct zrts_world *w, const struct zrts_command *cmd);
void zrts_step(struct zrts_world *w);
uint64_t zrts_state_digest(const struct zrts_world *w);
size_t zrts_encode(const struct zrts_world *base, const struct zrts_world *now, uint8_t *out,
                   size_t cap);
/* Supply distinct client and scratch worlds. Failure preserves the client. */
bool zrts_decode(struct zrts_world *client, struct zrts_world *scratch, const uint8_t *data,
                 size_t len);
size_t zrts_inspect_json(const struct zrts_world *w, char *out, size_t cap);
bool zrts_battle_init(struct zrts_world *w, uint32_t seed);
bool zrts_playtest_run(struct zrts_world *w, uint32_t seed);
#endif
