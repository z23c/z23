/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef SKY_COMBAT_FLY_SESSION_H
#define SKY_COMBAT_FLY_SESSION_H

#include <stdbool.h>
#include <stdint.h>

enum {
    FLY_SIM_REVISION = 1,
    FLY_PILOT_SLOTS = 2,
    FLY_STEP_HZ = 60,
};

enum fly_result {
    FLY_OK,
    FLY_BAD_REVISION,
    FLY_WRONG_EPOCH,
    FLY_STALE_SLOT,
    FLY_INVALID_INPUT,
    FLY_CAPACITY,
    FLY_PREREQUISITE,
    FLY_TICK_EXHAUSTED,
};

struct fly_config {
    uint32_t simulation_revision;
    uint32_t seed;
    uint32_t epoch;
    uint32_t host_slot; /* Slots 0 and 1 are active for the whole epoch. */
};

struct fly_pilot_sample {
    uint32_t epoch;
    uint32_t tick;
    uint32_t slot;
    uint64_t actions;
};

struct fly_pilot_input {
    uint64_t actions;
    bool present;
};

struct fly_observation {
    struct fly_config config;
    uint32_t tick; /* Next tick to execute. */
    uint32_t confirmed_tick;
    bool has_confirmed_tick;
    struct fly_pilot_input pending[FLY_PILOT_SLOTS];
};

/* One world owner, with caller-owned storage. Use fly_inspect for a snapshot. */
struct fly_session {
    struct fly_observation state;
};

/* Initialize fresh storage or replace a world. For reset, supply a distinct
 * nonzero epoch so samples in flight from the previous world are rejected. */
enum fly_result fly_init(struct fly_session *out, const struct fly_config *cfg);

/* Admit one sample per active slot for the next tick. All action bits are
 * opaque. A second sample for an occupied slot returns FLY_CAPACITY. */
enum fly_result fly_admit(struct fly_session *s, const struct fly_pilot_sample *sample);

/* Execute and confirm exactly expected_tick, consuming pending input. Each
 * missing sample is neutral. Advance by one 1/FLY_STEP_HZ interval. At
 * UINT32_MAX, start a new epoch before further admission or stepping. */
enum fly_result fly_step(struct fly_session *s, uint32_t expected_tick);

/* After successful init, copy current state into caller-owned storage.
 * Refused operations leave the session and any output unchanged. */
enum fly_result fly_inspect(const struct fly_session *s, struct fly_observation *out);

#endif
