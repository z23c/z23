/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDUEL_H
#define ZDUEL_H

/* Deterministic 1v1 3D martial arts and sword duel. One step is one tick.
 * Y is up; facing_yaw 0 looks along +Z and grows toward +X (radians).
 * No heap, no globals. Every call that returns false zeroes its outputs. */

#include <stdint.h>

#define ZDUEL_FIGHTERS 2u
#define ZDUEL_MAX 100          /* hp, stamina and posture ceiling */
#define ZDUEL_ARENA 6.0f       /* x and z stay within +/- this */
#define ZDUEL_PARRY_TICKS 8u   /* guard this fresh at impact deflects */
#define ZDUEL_DIFFICULTIES 3u  /* 0 dummy, 1 sparring, 2 master */

typedef enum {
    ZDUEL_IDLE, ZDUEL_WALK, ZDUEL_GUARD, ZDUEL_DODGE_STEP, ZDUEL_JAB,
    ZDUEL_ROUNDHOUSE_KICK, ZDUEL_SWORD_DIAG_SLASH,
    ZDUEL_SWORD_OVERHEAD_CLEAVE, ZDUEL_SWORD_THRUST,
    ZDUEL_STAGGERED, ZDUEL_KO, /* set by the engine, never requested */
    ZDUEL_MOVE_COUNT
} zduel_move;

typedef enum {
    ZDUEL_PHASE_NONE, ZDUEL_PHASE_STARTUP, ZDUEL_PHASE_ACTIVE,
    ZDUEL_PHASE_RECOVERY
} zduel_phase;

/* Event bits, reported for the fighter they happened to. */
enum {
    ZDUEL_EV_HIT = 1u, ZDUEL_EV_BLOCKED = 2u, ZDUEL_EV_PARRIED = 4u,
    ZDUEL_EV_DEFLECTED = 8u, ZDUEL_EV_POSTURE_BREAK = 16u, ZDUEL_EV_KO = 32u
};

typedef struct zduel_fighter {
    float pos[3];
    float facing_yaw;
    int32_t hp, stamina, posture;
    uint32_t hitstop_ticks, combo_step;
    uint32_t move_kind, move_tick;
    uint32_t stagger_ticks, guard_ticks, guard_rearm, combo_ticks;
    uint32_t has_hit; /* this move already made contact */
} zduel_fighter;

typedef struct zduel_match {
    zduel_fighter fighter[ZDUEL_FIGHTERS];
    uint32_t tick;
} zduel_match;

/* move: requested zduel_move. dir: x,z heading for walk/dodge, each in [-1,1]. */
typedef struct zduel_input {
    uint32_t move;
    float dir[2];
} zduel_input;

typedef struct zduel_events {
    uint32_t flags[ZDUEL_FIGHTERS];
} zduel_events;

/* World-space cut plane of a live sword slash: the point lies on the blade
 * and the unit normal is perpendicular to the swing (mesh slicer input). */
typedef struct zduel_plane {
    float point[3];
    float normal[3];
} zduel_plane;

bool zduel_init(zduel_match *match);
/* Advance one tick. On bad input or state, events are zeroed and the match
 * is left untouched. */
bool zduel_step(zduel_match *match, const zduel_input input[ZDUEL_FIGHTERS],
                zduel_events *events);
zduel_phase zduel_fighter_phase(const zduel_fighter *fighter);
/* True only while fighter `who` is in the active frames of a slash. */
bool zduel_blade_plane(const zduel_match *match, uint32_t who, zduel_plane *out);
bool zduel_ai_decide(const zduel_match *match, uint32_t who,
                     uint32_t difficulty, zduel_input *out);

#endif
