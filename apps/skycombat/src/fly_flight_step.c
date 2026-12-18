/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#endif

#include <math.h>
#include <stdio.h>
#include <string.h>
#include "sky_combat/fly_flight_step.h"
#include "sky_combat/game_runtime.h"
#include <raymath.h>

#define FLIGHT_BIT(shift) (UINT64_C(1) << (shift))
#define FLIGHT_ACTION_MASK (UINT64_C(0xffffffff) | FLIGHT_BIT(FLY_FLIGHT_THROTTLE_SHIFT) | \
    FLIGHT_BIT(FLY_FLIGHT_FIRE_SHIFT) | FLIGHT_BIT(FLY_FLIGHT_BOOST_SHIFT) | \
    FLIGHT_BIT(FLY_FLIGHT_MATCH_SHIFT))

/* The retained model APIs use implicit clock and RNG calls. Bind the scope
 * only around synchronous model work, with no renderer or device callbacks. */
static thread_local struct fly_flight *active_flight;

int fly_flight_model_random(int lo, int hi)
{
    if (!active_flight) return GetRandomValue(lo, hi);

    /* Weyl sequence and integer mixer. Zero is a valid initial state. */
    uint32_t value = (active_flight->rng += UINT32_C(0x9e3779b9));
    value = (value ^ (value >> 16)) * UINT32_C(0x21f0aaad);
    value = (value ^ (value >> 15)) * UINT32_C(0x735a2d97);
    value ^= value >> 15;
    uint64_t width = (uint64_t)((int64_t)hi - lo) + 1;
    return (int)((int64_t)lo + (int64_t)((uint64_t)value % width));
}

double fly_flight_model_time(void)
{
    return active_flight ? ((double)active_flight->session.state.tick + 1.0) / FLY_STEP_HZ
                         : sky_game_runtime_time();
}

static uint16_t encode_axis(float axis)
{
    if (!isfinite(axis)) return 0;
    return (uint16_t)(int16_t)round((double)Clamp(axis, -1.0f, 1.0f) * INT16_MAX);
}

static float decode_axis(uint64_t actions, unsigned shift)
{
    uint16_t bits = (uint16_t)(actions >> shift);
    int value = bits <= INT16_MAX ? (int)bits : (int)bits - 65536;
    return (float)value / INT16_MAX;
}

uint64_t fly_flight_actions(float lateral, float vertical, bool throttle,
                            bool fire, bool boost, bool match_action)
{
    return ((uint64_t)encode_axis(lateral) << FLY_FLIGHT_LATERAL_SHIFT) |
           ((uint64_t)encode_axis(vertical) << FLY_FLIGHT_VERTICAL_SHIFT) |
           ((uint64_t)throttle << FLY_FLIGHT_THROTTLE_SHIFT) |
           ((uint64_t)fire << FLY_FLIGHT_FIRE_SHIFT) |
           ((uint64_t)boost << FLY_FLIGHT_BOOST_SHIFT) |
           ((uint64_t)match_action << FLY_FLIGHT_MATCH_SHIFT);
}

aircraft_manager_t *fly_flight_create_offline_roster(struct fly_flight *flight)
{
    active_flight = flight;
    aircraft_manager_t *manager = aircraft_manager_create();
    if (manager &&
        (aircraft_manager_add_with_team(manager, "PLAYER 1", RED, false, true, 0) < 0 ||
         aircraft_manager_add_with_team(manager, "BLUE LEADER", BLUE, true, false, 1) < 0 ||
         aircraft_manager_add_with_team(manager, "BLUE WING", SKYBLUE, true, false, 1) < 0 ||
         aircraft_manager_add_with_team(manager, "RED LEADER", MAROON, true, false, 0) < 0 ||
         aircraft_manager_add_with_team(manager, "RED WING", ORANGE, true, false, 0) < 0)) {
        aircraft_manager_destroy(manager);
        manager = NULL;
    }
    if (manager) {
        for (int i = 1; i < manager->aircraft_count; ++i)
            manager->aircraft[i].ai_skill = 0.6f + (float)fly_flight_model_random(0, 39) / 100.0f;
    }
    active_flight = NULL;
    return manager;
}

static bool apply_boost_and_throttle(aircraft_t *aircraft, float *timer,
                                     uint64_t actions, float dt)
{
    *timer -= dt;
    bool boosted = (actions & FLIGHT_BIT(FLY_FLIGHT_BOOST_SHIFT)) && *timer <= 0;
    if (boosted) {
        *timer = 0.75f;
        aircraft->speed = AIRCRAFT_MAX_SPEED * 2.5f;
    }

    if (*timer > 0) {
        if (*timer < 0.5f)
            aircraft->speed = fmaxf(aircraft->speed - 300.0f * dt, AIRCRAFT_MAX_SPEED * 1.2f);
    } else if (actions & FLIGHT_BIT(FLY_FLIGHT_THROTTLE_SHIFT)) {
        aircraft->speed = fminf(aircraft->speed + 60.0f * dt, AIRCRAFT_MAX_SPEED * 1.2f);
    } else {
        aircraft->speed = fmaxf(aircraft->speed - 25.0f * dt, AIRCRAFT_MIN_SPEED);
    }
    return boosted;
}

static void control_pilot(struct fly_flight *flight, unsigned slot, uint64_t actions,
                          float dt, struct fly_flight_pilot_event *event)
{
    if (flight->aircraft_ids[slot] < 0) return;
    managed_aircraft_t *pilot = aircraft_manager_get(flight->aircraft, flight->aircraft_ids[slot]);
    if (!pilot || !pilot->aircraft || pilot->is_ai) return;

    aircraft_t *aircraft = pilot->aircraft;
    aircraft_update_responsive(aircraft, decode_axis(actions, FLY_FLIGHT_LATERAL_SHIFT),
                               decode_axis(actions, FLY_FLIGHT_VERTICAL_SHIFT), dt);
    event->boosted = apply_boost_and_throttle(aircraft, &flight->boost_timer[slot], actions, dt);
    event->fired = (actions & FLIGHT_BIT(FLY_FLIGHT_FIRE_SHIFT)) != 0;
    if (event->boosted || event->fired) {
        event->position = aircraft->position;
        event->forward = aircraft_get_forward_vector(aircraft);
        event->yaw = aircraft->yaw;
    }
    if (event->fired)
        aircraft_manager_fire_weapon(flight->aircraft, flight->aircraft_ids[slot]);
}

static void apply_collected_powerup(managed_aircraft_t *aircraft, powerup_type_t type)
{
    switch (type) {
        case POWERUP_HEALTH: aircraft->health = aircraft->max_health; break;
        case POWERUP_SHIELD: aircraft->powerup_effects.shield_active = true; break;
        case POWERUP_RAPID_FIRE: aircraft->powerup_effects.rapid_fire_active = true; break;
        case POWERUP_SPEED_BOOST: aircraft->powerup_effects.speed_boost_active = true; break;
        default: break;
    }
}

static void collect_aircraft_powerups(struct fly_flight *flight, struct fly_flight_events *events)
{
    powerup_manager_t *manager = flight->powerups;
    for (int i = 0; i < flight->aircraft->aircraft_count; ++i) {
        managed_aircraft_t *pilot = &flight->aircraft->aircraft[i];
        if (!pilot->aircraft) continue;
        Vector3 position = pilot->aircraft->position;
        for (int j = 0; j < manager->spawn_point_count; ++j) {
            const powerup_t *powerup = &manager->powerups[j];
            powerup_type_t type;
            if (powerup->active && Vector3Distance(position, powerup->position) < 10.0f &&
                powerup_manager_check_collection(manager, position, 10.0f, &type)) {
                apply_collected_powerup(pilot, type);
                unsigned index = events->pickup_count++;
                events->pickups[index].position = powerup->position;
                events->pickups[index].color = powerup->color;
            }
        }
    }
}

static void update_match_ledger(struct fly_flight *flight, float dt)
{
    /* match_state_set_team_scores owns validation of the full score update. */
    int scores[4] = {0};
    for (int i = 0; i < flight->aircraft->aircraft_count; ++i) {
        const managed_aircraft_t *aircraft = &flight->aircraft->aircraft[i];
        int team = aircraft->team_id;
        if (team >= 0 && team < 4) {
            if (aircraft->kills < 0 || aircraft->kills > 1000000 - scores[team]) {
                fprintf(stderr, "match roster: invalid or overflowing kill total\n");
                return;
            }
            scores[team] += aircraft->kills;
        }
    }
    if (match_state_set_team_scores(flight->match, scores)) match_state_update(flight->match, dt);
}

static bool flight_restart(struct fly_flight *flight)
{
    if (!match_state_restart(flight->match)) return false;
    aircraft_manager_reset_match(flight->aircraft);
    memset(flight->powerups->powerups, 0, sizeof(flight->powerups->powerups));
    flight->powerups->powerup_count = 0;
    flight->powerups->spawn_check_timer = 0;
    memset(flight->boost_timer, 0, sizeof(flight->boost_timer));
    return true;
}

static enum fly_result admit_flight_inputs(struct fly_session *candidate,
                                           uint32_t tick, const struct fly_pilot_input *inputs)
{
    for (unsigned slot = 0; slot < FLY_PILOT_SLOTS; ++slot) {
        if (inputs[slot].present) {
            struct fly_pilot_sample sample = {candidate->state.config.epoch, tick, slot, inputs[slot].actions};
            enum fly_result result = fly_admit(candidate, &sample);
            if (result != FLY_OK) return result;
        }
        uint64_t actions = candidate->state.pending[slot].actions;
        if ((actions & ~FLIGHT_ACTION_MASK) || (uint16_t)actions == 0x8000u ||
            (uint16_t)(actions >> FLY_FLIGHT_VERTICAL_SHIFT) == 0x8000u)
            return FLY_INVALID_INPUT;
    }
    return FLY_OK;
}

static bool flight_args_valid(const struct fly_flight *flight,
                              const struct fly_pilot_input inputs[FLY_PILOT_SLOTS],
                              const struct fly_flight_events *events)
{
    return flight && inputs && events && flight->aircraft && flight->powerups && flight->match;
}

enum fly_result fly_flight_step(struct fly_flight *flight, uint32_t tick,
                               const struct fly_pilot_input inputs[FLY_PILOT_SLOTS],
                               struct fly_flight_events *events)
{
    if (!flight_args_valid(flight, inputs, events))
        return FLY_INVALID_INPUT;

    struct fly_session candidate = flight->session;
    enum fly_result result = admit_flight_inputs(&candidate, tick, inputs);
    if (result != FLY_OK) return result;
    struct fly_observation admitted = candidate.state;
    result = fly_step(&candidate, tick);
    if (result != FLY_OK) return result;

    *events = (struct fly_flight_events){0};
    active_flight = flight;
    match_state_t *match = flight->match;
    unsigned host = admitted.config.host_slot;
    uint64_t host_actions = admitted.pending[host].actions;
    if (host_actions & FLIGHT_BIT(FLY_FLIGHT_MATCH_SHIFT)) {
        if (match->match_ended) events->restarted = flight_restart(flight);
        else if (flight->waiting_to_start && match_state_begin(match)) flight->waiting_to_start = false;
    }

    if (!flight->waiting_to_start && !match->match_ended) {
        const float dt = 1.0f / FLY_STEP_HZ;
        events->played = true;
        for (unsigned slot = 0; slot < FLY_PILOT_SLOTS; ++slot)
            control_pilot(flight, slot, admitted.pending[slot].actions, dt, &events->pilots[slot]);
        aircraft_manager_update(flight->aircraft, dt);
        powerup_manager_update(flight->powerups, dt);
        collect_aircraft_powerups(flight, events);
        update_match_ledger(flight, dt);
        events->finished = match->match_ended;
    }
    active_flight = NULL;
    flight->session = candidate;
    return FLY_OK;
}
