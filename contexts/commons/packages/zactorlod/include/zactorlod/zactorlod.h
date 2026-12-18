/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZACTORLOD_H
#define ZACTORLOD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zcrowdsim/zcrowdsim.h"
#include "zperception/zperception.h"
#include "zsimscale/zsimscale.h"

enum { ZACTORLOD_ARCHETYPES = 4, ZACTORLOD_MAX_ACTIVE = 1024 };
typedef enum { ZACTORLOD_HERO, ZACTORLOD_MID, ZACTORLOD_STAT } zactorlod_tier;
typedef enum {
    ZACTORLOD_HOME, ZACTORLOD_COMMUTING, ZACTORLOD_WORKING, ZACTORLOD_SHOPPING,
    ZACTORLOD_LEISURE, ZACTORLOD_ACTIVITIES
} zactorlod_activity;
typedef enum { ZACTORLOD_FOLLOW, ZACTORLOD_INVESTIGATE } zactorlod_action;

typedef struct { double x, y, z; } zactorlod_vec;
typedef struct {
    zactorlod_vec center;
    size_t work, shopping, leisure;
    uint32_t population[ZACTORLOD_ARCHETYPES];
} zactorlod_district;
typedef struct {
    double hero_enter, hero_exit, mid_enter, mid_exit;
    size_t hero_cap, mid_cap, admit_per_tick;
} zactorlod_config;

typedef struct {
    uint64_t id;
    size_t home, district;
    unsigned archetype, phase, sensed;
    zactorlod_tier tier;
    zactorlod_activity activity;
    zactorlod_action action;
    zactorlod_vec position, velocity, heading, preferred;
} zactorlod_actor;

/* One ledger per district. Cohorts are indexed by home and archetype.
 * The activity histogram is indexed by current district and archetype. */
typedef struct {
    uint64_t activity[ZACTORLOD_ARCHETYPES][ZACTORLOD_ACTIVITIES];
    struct {
        uint64_t first_id;
        uint32_t stat;
    } cohort[ZACTORLOD_ARCHETYPES];
} zactorlod_ledger;

typedef struct {
    const zactorlod_district *districts;
    size_t district_count;
    zactorlod_actor *actors;
    size_t actor_capacity;
    zactorlod_ledger *ledger;
    zcrowdsim_agent *crowd;
    zcrowdsim_vec *next;
    zcrowdsim_plane *planes;
    size_t plane_capacity;
} zactorlod_world;

typedef struct {
    size_t hero, mid, hero_cap, mid_cap;
    size_t promoted_hero, promoted_mid, demoted_hero, demoted_stat;
    uint64_t stat;
    double min_hero_clearance;
} zactorlod_frame;

/* Caller-owned backing storage. Read fields after a successful call;
 * the engine owns writes until reinitialized. Slot id zero means vacant. */
typedef struct {
    zactorlod_config config;
    zactorlod_world world;
    zactorlod_frame frame;
    uint64_t tick, total;
} zactorlod;

typedef struct {
    zactorlod_vec player, view;
    double dt;
    unsigned minute;
    uint64_t interaction_id;
    const zss_governor *governor;
    const zper_stimulus *stimuli;
    size_t stimulus_count;
    const zper_aabb *occluders;
    size_t occluder_count;
    const zcrowdsim_wall *walls;
    size_t wall_count;
} zactorlod_input;

/* Initializes all residents as STAT at midnight. The caller supplies one
 * crowd agent and next velocity per actor slot. Plane capacity must cover
 * max(1, 2 * (hero_cap - 1 + wall_count)) for each step. */
bool zactorlod_init(zactorlod *city, const zactorlod_config *config,
                    const zactorlod_world *world);
/* Call at 60 Hz. dt is finite and in [1e-6, 1/30]. Clock minute is in
 * [0, 1439]. Zero view is omnidirectional. A governor is required.
 * Scene arrays may be null only when their count is zero. */
bool zactorlod_step(zactorlod *city, const zactorlod_input *input);

#endif
