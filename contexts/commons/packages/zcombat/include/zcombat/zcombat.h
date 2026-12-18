/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCOMBAT_H
#define ZCOMBAT_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    ZCOMBAT_PHYSICAL, ZCOMBAT_FIRE, ZCOMBAT_ICE, ZCOMBAT_TRUE
} zcombat_type;

typedef struct zcombat_status {
    uint32_t ticks, amount;
    zcombat_type type;
    bool buff; /* flat outgoing bonus instead of periodic damage */
} zcombat_status;

typedef struct zcombat_actor {
    uint32_t hp, resource, armor, fire, ice;
    zcombat_status *effects;
    size_t count;
} zcombat_actor;

typedef struct zcombat_ability {
    zcombat_type type;
    uint32_t power, cost, cooldown, remaining, crit_per_10000;
} zcombat_ability;

uint32_t zcombat_damage(zcombat_actor *target, zcombat_type type, uint32_t power);
bool zcombat_cast(zcombat_actor *source, zcombat_actor *target,
                  zcombat_ability *ability, uint32_t *rng);
void zcombat_tick(zcombat_actor *actor);
void zcombat_cooldown(zcombat_ability *ability);

typedef struct zcombat_vec {
    int32_t x, y, z;
} zcombat_vec;

typedef struct zcombat_projectile {
    zcombat_vec position, velocity;
    uint32_t ticks;
} zcombat_projectile;

typedef enum {
    ZCOMBAT_INVALID, ZCOMBAT_MOVED, ZCOMBAT_HIT, ZCOMBAT_EXPIRED
} zcombat_step;

/* Sweep one tick against a closed sphere. Hit consumes the projectile. */
zcombat_step zcombat_travel(zcombat_projectile *shot, zcombat_vec center, uint32_t radius);

typedef struct zcombat_team {
    uint32_t id, score;
    int32_t rating;
} zcombat_team;

bool zcombat_score(zcombat_team *team, uint32_t points);
void zcombat_scoreboard(zcombat_team *teams, size_t count);
/* First team's result in half points (0 loss, 1 draw, 2 win). */
bool zcombat_elo_update(zcombat_team *a, zcombat_team *b, unsigned result, uint16_t k);

typedef struct zcombat_bracket {
    uint32_t *slots; /* consecutive pairs of team IDs, zero for a bye */
    size_t capacity, count;
} zcombat_bracket;

bool zcombat_bracket_seed(zcombat_bracket *bracket, const zcombat_team *ranked, size_t count);
bool zcombat_advance(zcombat_bracket *bracket, const uint32_t *winners, size_t count);

#endif
