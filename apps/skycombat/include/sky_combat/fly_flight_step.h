/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef SKY_COMBAT_FLY_FLIGHT_STEP_H
#define SKY_COMBAT_FLY_FLIGHT_STEP_H

#include "sky_combat/fly_session.h"
#include "sky_combat/models/aircraft_manager.h"
#include "sky_combat/models/match_rules.h"

enum {
    FLY_FLIGHT_LATERAL_SHIFT = 0,
    FLY_FLIGHT_VERTICAL_SHIFT = 16,
    FLY_FLIGHT_THROTTLE_SHIFT = 48,
    FLY_FLIGHT_FIRE_SHIFT = 49,
    FLY_FLIGHT_BOOST_SHIFT = 56,
    FLY_FLIGHT_MATCH_SHIFT = 57,
};

struct fly_flight {
    struct fly_session session;
    aircraft_manager_t *aircraft;
    powerup_manager_t *powerups;
    match_state_t *match;
    int aircraft_ids[FLY_PILOT_SLOTS]; /* -1 leaves the slot AI-controlled or vacant. */
    float boost_timer[FLY_PILOT_SLOTS];
    uint32_t rng;
    bool waiting_to_start; /* Set for the offline menu, or begin the match before stepping. */
};

struct fly_flight_pilot_event {
    bool boosted, fired;
    Vector3 position, forward;
    float yaw;
};

struct fly_flight_events {
    bool played, restarted, finished;
    struct fly_flight_pilot_event pilots[FLY_PILOT_SLOTS];
    unsigned pickup_count;
    struct {
        Vector3 position;
        Color color;
    } pickups[sizeof(((powerup_manager_t *)0)->powerups) / sizeof(powerup_t)];
};

/* Revision 1. The remaining axis, held and edge bits are reserved and zero.
 * Nonfinite axes are neutral. The -32768 encoding is reserved. */
uint64_t fly_flight_actions(float lateral, float vertical, bool throttle,
                            bool fire, bool boost, bool match_action);

/* Create the original offline roster using the session RNG. The caller owns
 * the returned manager and binds slot 0 to the first aircraft. */
aircraft_manager_t *fly_flight_create_offline_roster(struct fly_flight *flight);

/* One confirmed tick. Both samples describe this tick. A slot without a
 * sample here or in the A00 pending input is neutral. Only the host can start
 * or restart. Refused calls leave the world and events untouched. Model and
 * session storage belongs to the caller. */
enum fly_result fly_flight_step(struct fly_flight *flight, uint32_t tick,
                               const struct fly_pilot_input inputs[FLY_PILOT_SLOTS],
                               struct fly_flight_events *events);

/* Build-time adapters for the legacy model calls. During a flight operation
 * they read the active world's RNG and tick; standalone model calls retain
 * their original providers. */
int fly_flight_model_random(int lo, int hi);
double fly_flight_model_time(void);

#endif
