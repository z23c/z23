/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCUEPHYS_H
#define ZCUEPHYS_H
#include <stdint.h>

enum { ZC_MAX = 22 };
typedef enum { ZC_SNOOKER, ZC_EIGHT, ZC_NINE } zc_game;
typedef struct { double x, y; } zc_vec;
typedef struct {
    zc_vec p, v;
    double wx, wy, wz;
    unsigned pocket;
} zc_ball;
typedef struct {
    double length, width, radius, mass, corner, side;
    double slide, roll, spin, throw_mu, rail_mu, restitution;
    unsigned count;
    zc_ball balls[ZC_MAX];
} zc_table;
typedef struct {
    double mass, end_mass, speed, heading, elevation, a, b;
} zc_cue;

bool zc_init(zc_table *table, zc_game game);
bool zc_add(zc_table *table, const zc_ball *ball);
bool zc_rack(zc_table *table, zc_game game);
bool zc_strike(zc_table *table, unsigned index, const zc_cue *cue);
double zc_slide_time(const zc_table *table, unsigned index);
bool zc_advance(zc_table *table, double seconds);
double zc_energy(const zc_table *table);
uint64_t zc_digest(const zc_table *table);
#endif
