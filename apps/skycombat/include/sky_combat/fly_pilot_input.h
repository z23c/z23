/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef SKY_COMBAT_FLY_PILOT_INPUT_H
#define SKY_COMBAT_FLY_PILOT_INPUT_H

#include "sky_combat/fly_session.h"
#include "znetplay/znetplay.h"

/* Simulation revision 1, at FLY_STEP_HZ. Changing this allocation requires
 * a new simulation revision. The outer ZNI bundle version is independent.
 *
 * Bits  0..15: lateral (negative left, positive right).
 * Bits 16..31: vertical (negative up, positive down).
 * Bits 32..47: reserved, zero (no third gameplay axis).
 * Bits 48..55: held byte (bit 0 throttle, bit 1 guns, bits 2..7 reserved).
 * Bits 56..63: edge byte (bit 0 boost, bit 1 missile, bit 2 roll left,
 *              bit 3 roll right, bits 4..7 reserved).
 * Axes are signed two's-complement in [-32767, 32767]. -32768 is reserved.
 * Finite values saturate at +/-1 and round half away from zero after scaling.
 * Camera motion, menu actions and fleet commands are outside this mapping.
 */
enum fly_pilot_held {
    FLY_PILOT_THROTTLE = 1u << 0, /* Existing game brake input / Shift. */
    FLY_PILOT_GUNS = 1u << 1,
};
enum fly_pilot_edge {
    FLY_PILOT_BOOST = 1u << 0,
    FLY_PILOT_MISSILE = 1u << 1,
    FLY_PILOT_ROLL_LEFT = 1u << 2,
    FLY_PILOT_ROLL_RIGHT = 1u << 3,
};

struct fly_pilot_controls {
    float lateral;
    float vertical;
    uint8_t held;
    uint8_t edges;
};

/* The live sampler supplies held levels on every tick and consumes each
 * latched press on one tick, including during catch-up. Replay reads words.
 * Invalid controls or reserved values leave output unchanged. */
enum fly_result fly_pilot_pack(const struct fly_pilot_controls *controls,
                              znetplay_input_t *out);
enum fly_result fly_pilot_unpack(znetplay_input_t input,
                                struct fly_pilot_controls *out);
/* Carry a valid prior word into a predicted tick with all edges cleared. */
znetplay_input_t fly_pilot_predict(znetplay_input_t prior);

/* Zero-init both roles per admitted epoch. The caller binds each bundle to
 * its admitted pilot slot. Slot, epoch and revision live outside ZNI. */
struct fly_pilot_history {
    struct znetplay_input_bundle recent[FLY_PILOT_SLOTS];
};

struct fly_pilot_delivery {
    uint32_t next_tick[FLY_PILOT_SLOTS];
};

/* The first recorded tick can be any tick below UINT32_MAX. Subsequent
 * records for that slot must be contiguous. Retain at most eight samples. */
enum fly_result fly_pilot_record(struct fly_pilot_history *history, uint32_t slot,
                                uint32_t tick, znetplay_input_t input);
enum znetplay_status fly_pilot_encode(const struct fly_pilot_history *history,
                                     uint32_t slot, uint32_t confirmed_tick,
                                     const uint64_t *state_hash, uint8_t *packet,
                                     size_t capacity, size_t *len);

/* Decode and return only as-yet-undelivered samples, preserving hash metadata.
 * A stale or duplicate bundle succeeds with zero samples. A valid bundle that
 * skips the expected tick returns FLY_PREREQUISITE and keeps the cursor and
 * output intact. Retry with older coverage or resume from a recovered
 * checkpoint by setting that slot's next_tick. Other failures also leave
 * the cursor and output intact. UINT32_MAX ends the epoch, as in fly_session. */
enum fly_result fly_pilot_receive(struct fly_pilot_delivery *cursor, uint32_t slot,
                                 const uint8_t *packet, size_t len,
                                 struct znetplay_input_bundle *out);

#endif
