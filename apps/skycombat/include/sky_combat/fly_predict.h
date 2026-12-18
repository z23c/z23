/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef SKY_COMBAT_FLY_PREDICT_H
#define SKY_COMBAT_FLY_PREDICT_H

#include "sky_combat/fly_checkpoint.h"
#include "sky_combat/fly_pilot_input.h"

enum { FLY_PREDICT_HISTORY = 64 };

typedef void (*fly_predict_effects_fn)(void *context, uint32_t tick,
                                       const struct fly_flight_events *events);

struct fly_predict {
    struct fly_flight *flight;
    struct znetplay_rollback rollback;
    uint8_t *scratch;
    struct fly_flight_events effects[FLY_PREDICT_HISTORY];
    uint32_t next_effect_tick;
    bool needs_snapshot;
    fly_predict_effects_fn emit;
    void *context;
};

/* Bind an initialized tick-zero world with an already started match and
 * empty pending input. Each of 65 equally sized storage blocks must fit a
 * size_t plus the largest checkpoint expected during play. The caller
 * owns the world, driver and disjoint storage for the entire epoch.
 * Calls and the optional synchronous effects sink must not reenter the driver. */
enum znetplay_status fly_predict_init(struct fly_predict *driver,
    struct fly_flight *flight, uint32_t local_slot, void *storage, size_t bytes,
    fly_predict_effects_fn emit, void *context);

/* Advance one 60 Hz tick. Pass the peer word if it arrived on time.
 * Words use fly_pilot_pack. The flight step consumes axes, throttle, guns
 * and boost. Match lifecycle is managed outside the pilot input stream. */
enum znetplay_status fly_predict_step(struct fly_predict *driver,
    znetplay_input_t local, const znetplay_input_t *remote);

/* Apply up to ZNETPLAY_INPUT_BUNDLE_MAX peer inputs in ascending tick order.
 * Inputs must be from the admitted epoch and peer. Future samples belong to
 * the caller until that tick runs. Corrections replay once from the earliest
 * changed tick. ZNETPLAY_ERR_NOT_FOUND requests an authoritative checkpoint. */
enum znetplay_status fly_predict_receive(struct fly_predict *driver,
    const struct znetplay_tick_input *samples, size_t count);

/* Install a canonical post-tick image from the admitted host. Resume at
 * tick + 1. The image covers skipped gameplay without emitting old effects.
 * The caller can resupply local inputs after the image during catch-up.
 * Stats and the actual confirmed frontier are available through rollback. */
enum znetplay_status fly_predict_recover(struct fly_predict *driver,
    uint32_t tick, const void *image, size_t bytes);

#endif
