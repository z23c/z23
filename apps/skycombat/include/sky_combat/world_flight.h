/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef SKY_COMBAT_WORLD_FLIGHT_H
#define SKY_COMBAT_WORLD_FLIGHT_H

#include "znetplay/znetplay.h"

#define WORLD_FLIGHT_HZ 60u
#define WORLD_FLIGHT_RING_COUNT 12u
#define WORLD_FLIGHT_FIRE_TICKS 6u

struct world_aircraft {
    float pos[3], speed, yaw, pitch, roll, roll_rate, load;
    uint8_t next_ring;
    uint16_t fire_cooldown;
    uint32_t rings_cleared, laps_completed;
};

struct world_pilot_cmd {
    int16_t roll_mrad;
    int16_t pitch_mrad;
    uint16_t throttle_permille;
    bool boost, fire;
};

/* Run two 120 Hz substeps. A cooldown of WORLD_FLIGHT_FIRE_TICKS after
 * the step signals an accepted fire command. Resolve one shot that tick. */
void world_flight_step(struct world_aircraft *ac, const struct world_pilot_cmd *cmd);

void world_flight_to_entity_state(const struct world_aircraft *ac, uint32_t entity_id,
                                  uint16_t hp, uint8_t team, uint32_t flags,
                                  struct znetplay_entity_state *out);

/* Test the next ordered gate in the forward direction. On success, report
 * the zero-based gate ID and total completed laps through optional outputs. */
bool world_flight_check_ring(struct world_aircraft *ac, const float prev_pos[3],
                             uint32_t *out_ring_id, uint32_t *out_laps);

/* Query one newly accepted shot, or aim from a ready aircraft (cooldown 0).
 * Takes the closest opposing live sphere, breaking ties by slot index. */
int world_flight_check_gun_hit(const struct world_aircraft *shooter, uint8_t shooter_team,
                              const struct world_aircraft *targets, const uint8_t *teams,
                              const bool *alive, size_t count, int shooter_idx);

#endif
