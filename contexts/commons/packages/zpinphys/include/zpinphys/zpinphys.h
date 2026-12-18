/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPINPHYS_H
#define ZPINPHYS_H
#include <stddef.h>
#include <stdint.h>

#define ZP_CAPACITY 64
#define ZP_SPACING 0.3048
#define ZP_ALL 1023u
#define ZP_BALL 10

typedef struct { double z, radius; } zp_station;
typedef struct { double mass, cm, axial, transverse, base; } zp_solid;
typedef struct { double x, y, z; } zp_vec;
typedef struct {
    zp_vec position, velocity, axis, meridian, angular_momentum;
    double mass, axial, transverse;
    bool fallen;
} zp_body;

typedef struct {
    double linear_error, angular_error, energy_gain, dissipated;
    uint64_t ball_hits, pin_hits, wall_hits;
} zp_audit;

typedef struct {
    zp_solid pin;
    zp_body body[11];
    zp_audit audit;
    double time;
} zp_deck;

typedef struct { zp_vec linear, angular; double kinetic; } zp_totals;
typedef enum { ZP_INVALID, ZP_OPEN, ZP_STRIKE, ZP_SPARE, ZP_SPLIT } zp_score;

bool zp_integrate(const zp_station *profile, size_t count, double density, zp_solid *out);
bool zp_tenpin(zp_solid *out);
double zp_critical(zp_solid pin);
bool zp_setup(zp_deck *deck, double spacing, double ball_mass, double offset, zp_vec velocity);
bool zp_impulse(zp_deck *deck, unsigned index, zp_vec arm, zp_vec impulse);
bool zp_step(zp_deck *deck, double dt);
zp_totals zp_account(const zp_deck *deck);
unsigned zp_standing(const zp_deck *deck);
zp_score zp_classify(unsigned standing, unsigned delivery);
uint64_t zp_digest(const zp_deck *deck);
#endif
