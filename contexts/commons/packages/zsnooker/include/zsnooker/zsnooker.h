/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSNOOKER_H
#define ZSNOOKER_H
#include <stdint.h>

typedef struct { double x, y, z; } zs_vec;
typedef struct { zs_vec p, v, w; } zs_ball;
typedef enum { ZS_SNOOKER, ZS_EIGHT, ZS_NINE } zs_game;
typedef struct {
    double length, width, radius, mass, nose, mouth, drop;
    unsigned count;
} zs_table;
typedef struct {
    double radius, slide, roll, decay;
} zs_cloth;
typedef struct {
    double speed, heading, elevation, side, high, cue_mass, tip_mass, restitution;
} zs_cue;
typedef struct {
    zs_ball ball[22];
    uint32_t live;
} zs_layout;
typedef struct {
    unsigned first, target;
    uint32_t remaining, potted;
    bool rail, scratch, after_last_red;
} zs_shot;
typedef enum { ZS_TIME, ZS_PHASE, ZS_PAIR, ZS_RAIL, ZS_JAW, ZS_DROP } zs_kind;
typedef struct { zs_kind kind; double time; unsigned a, b; } zs_event;

bool zs_strike(zs_ball *ball, zs_table table, zs_cue cue);
double zs_skid(zs_ball ball, zs_cloth cloth);
bool zs_move(zs_ball *ball, zs_cloth cloth, double seconds);
bool zs_hit(zs_ball *a, zs_ball *b, double radius, double e, double friction);
bool zs_bank(zs_ball *ball, zs_table table, zs_vec inward, double e, double friction);
bool zs_preset(zs_game game, zs_table *table);
bool zs_rack(zs_game game, zs_layout *layout);
bool zs_valid_rack(zs_game game, const zs_layout *layout);
bool zs_legal(zs_game game, zs_shot shot);
bool zs_next(zs_layout *layout, zs_game game, double limit, zs_event *event);
#endif
