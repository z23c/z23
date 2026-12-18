/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/fly_predict.h"

#include <string.h>

static_assert(FLY_PREDICT_HISTORY <= ZNETPLAY_MAX_ROLLBACK_TICKS);
static_assert(FLY_PILOT_SLOTS == 2);

static bool predict_valid_word(znetplay_input_t word)
{
    struct fly_pilot_controls controls;
    return fly_pilot_unpack(word, &controls) == FLY_OK;
}

static uint32_t predict_peer(const struct znetplay_rollback *ring)
{
    return 1u - ring->local_player;
}

static bool predict_image_fits(size_t block, size_t bytes)
{
    return block > sizeof(size_t) && bytes <= block - sizeof(size_t);
}

enum znetplay_status fly_predict_init(struct fly_predict *driver,
    struct fly_flight *flight, uint32_t local_slot, void *storage, size_t bytes,
    fly_predict_effects_fn emit, void *context)
{
    size_t image_size;
    if (!driver || !storage || local_slot >= FLY_PILOT_SLOTS ||
        !fly_checkpoint_save(flight, NULL, 0, &image_size))
        return ZNETPLAY_ERR_ARG;
    const struct fly_observation *state = &flight->session.state;
    if (state->tick || state->has_confirmed_tick || flight->waiting_to_start ||
        !flight->match->match_started ||
        state->pending[0].present || state->pending[1].present)
        return ZNETPLAY_ERR_ORDER;

    size_t block = bytes / (FLY_PREDICT_HISTORY + 1u);
    if (!predict_image_fits(block, image_size)) return ZNETPLAY_ERR_CAPACITY;

    *driver = (struct fly_predict){.flight = flight, .emit = emit, .context = context,
        .scratch = (uint8_t *)storage + block * FLY_PREDICT_HISTORY};
    return znetplay_rollback_init(&driver->rollback, FLY_PREDICT_HISTORY,
                                  FLY_PILOT_SLOTS, local_slot, storage, bytes, block);
}

static enum znetplay_status predict_save(struct fly_predict *driver, uint32_t tick)
{
    size_t size;
    size_t block = driver->rollback.state_size;
    if (!fly_checkpoint_save(driver->flight, driver->scratch + sizeof(size),
                             block - sizeof(size), &size))
        return ZNETPLAY_ERR_CAPACITY;
    memcpy(driver->scratch, &size, sizeof(size));
    memset(driver->scratch + sizeof(size) + size, 0, block - sizeof(size) - size);
    return znetplay_rollback_save_state(&driver->rollback, tick, driver->scratch, block);
}

static bool predict_restore(struct fly_predict *driver, uint32_t tick)
{
    size_t block = driver->rollback.state_size;
    if (znetplay_rollback_load_state(&driver->rollback, tick, driver->scratch, block) != ZNETPLAY_OK)
        return false;
    size_t bytes;
    memcpy(&bytes, driver->scratch, sizeof(bytes));
    return predict_image_fits(block, bytes) &&
           fly_checkpoint_load(driver->flight, driver->scratch + sizeof(bytes), bytes);
}

static enum znetplay_status predict_inputs(struct znetplay_rollback *ring,
    uint32_t tick, struct fly_pilot_input inputs[FLY_PILOT_SLOTS])
{
    for (uint32_t slot = 0; slot < FLY_PILOT_SLOTS; ++slot) {
        bool predicted;
        znetplay_input_t word;
        enum znetplay_status status = znetplay_rollback_get_input(ring, tick, slot, &word, &predicted);
        if (status != ZNETPLAY_OK) return status;
        if (predicted) {
            word = fly_pilot_predict(word);
            /* Compare late authority with the exact word the game used. */
            ring->slots[tick % ring->max_rollback_ticks].predicted_input[slot] = word;
        }

        /* B03 and the flight step share these bits. Their other edge bits
         * have different meanings, so pass only boost to the flight step. */
        const uint64_t flight_bits = UINT64_C(0xffffffff) |
            (UINT64_C(1) << FLY_FLIGHT_THROTTLE_SHIFT) |
            (UINT64_C(1) << FLY_FLIGHT_FIRE_SHIFT) |
            (UINT64_C(1) << FLY_FLIGHT_BOOST_SHIFT);
        inputs[slot] = (struct fly_pilot_input){.actions = word & flight_bits, .present = true};
    }
    return ZNETPLAY_OK;
}

static enum znetplay_status predict_simulate(struct fly_predict *driver, uint32_t tick)
{
    struct fly_pilot_input inputs[FLY_PILOT_SLOTS];
    enum znetplay_status status = predict_inputs(&driver->rollback, tick, inputs);
    if (status != ZNETPLAY_OK) return status;
    return fly_flight_step(driver->flight, tick, inputs,
                           &driver->effects[tick % FLY_PREDICT_HISTORY]) == FLY_OK
        ? ZNETPLAY_OK : ZNETPLAY_ERR_ORDER;
}

static void predict_emit_confirmed(struct fly_predict *driver)
{
    const struct znetplay_rollback *ring = &driver->rollback;
    while (ring->has_confirmed_tick && driver->next_effect_tick <= ring->confirmed_tick &&
           driver->next_effect_tick < driver->flight->session.state.tick) {
        uint32_t tick = driver->next_effect_tick++;
        if (driver->emit)
            driver->emit(driver->context, tick, &driver->effects[tick % FLY_PREDICT_HISTORY]);
    }
}

static bool predict_kept_input_matches(const struct znetplay_rollback *ring, uint32_t tick,
    uint32_t pilot, znetplay_input_t word)
{
    const struct znetplay_tick_slot *slot = &ring->slots[tick % ring->max_rollback_ticks];
    return !slot->occupied || slot->tick != tick || !slot->input_confirmed[pilot] ||
           slot->confirmed_input[pilot] == word;
}

static bool predict_step_words_valid(znetplay_input_t local, const znetplay_input_t *remote)
{
    return predict_valid_word(local) && (!remote || predict_valid_word(*remote));
}

enum znetplay_status fly_predict_step(struct fly_predict *driver,
    znetplay_input_t local, const znetplay_input_t *remote)
{
    if (!driver || !driver->flight || !predict_step_words_valid(local, remote))
        return ZNETPLAY_ERR_ARG;
    if (driver->needs_snapshot) return ZNETPLAY_ERR_NOT_FOUND;
    uint32_t tick = driver->flight->session.state.tick;
    if (tick == UINT32_MAX) return ZNETPLAY_ERR_ORDER;

    struct znetplay_rollback *ring = &driver->rollback;
    if (!predict_kept_input_matches(ring, tick, ring->local_player, local) ||
        (remote && !predict_kept_input_matches(ring, tick, predict_peer(ring), *remote)))
        return ZNETPLAY_ERR_WIRE;
    enum znetplay_status status = predict_save(driver, tick);
    if (status != ZNETPLAY_OK) return status;
    if (remote) {
        status = znetplay_rollback_receive_remote_input(ring, tick, predict_peer(ring), *remote, NULL);
        if (status != ZNETPLAY_OK) return status;
    }
    status = znetplay_rollback_record_local_input(ring, tick, local);
    if (status != ZNETPLAY_OK) return status;
    status = predict_simulate(driver, tick);
    if (status == ZNETPLAY_OK) predict_emit_confirmed(driver);
    else driver->needs_snapshot = true;
    return status;
}

static bool predict_replay(struct fly_predict *driver, uint32_t from)
{
    uint32_t through = driver->rollback.current_tick;
    if (!predict_restore(driver, from)) return false;
    for (uint32_t tick = from; tick <= through; ++tick) {
        if (predict_save(driver, tick) != ZNETPLAY_OK ||
            predict_simulate(driver, tick) != ZNETPLAY_OK) return false;
    }
    return true;
}

static bool predict_retired(const struct znetplay_rollback *ring, uint32_t tick)
{
    return ring->has_confirmed_tick && tick <= ring->confirmed_tick &&
           (ring->current_tick - tick >= ring->max_rollback_ticks ||
            (ring->has_snapshot && tick <= ring->snapshot_tick));
}

static enum znetplay_status predict_validate_samples(const struct znetplay_rollback *ring,
    const struct znetplay_tick_input *samples, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uint32_t tick = samples[i].tick;
        if (!predict_valid_word(samples[i].input) || (i && samples[i - 1].tick >= tick))
            return ZNETPLAY_ERR_ARG;
        if (!ring->has_current_tick || tick > ring->current_tick)
            return ZNETPLAY_ERR_ORDER;
    }
    return ZNETPLAY_OK;
}

static enum znetplay_status predict_confirm(struct znetplay_rollback *ring,
    const struct znetplay_tick_input *samples, size_t count, uint32_t *rewind)
{
    for (size_t i = 0; i < count; ++i) {
        uint32_t tick = samples[i].tick;
        if (predict_retired(ring, tick)) continue;

        struct znetplay_rollback_event event;
        enum znetplay_status status = znetplay_rollback_receive_remote_input(
            ring, tick, predict_peer(ring), samples[i].input, &event);
        if (status != ZNETPLAY_OK) return status;
        if (event.rollback_needed && event.resim_from_tick < *rewind)
            *rewind = event.resim_from_tick;
    }
    return ZNETPLAY_OK;
}

enum znetplay_status fly_predict_receive(struct fly_predict *driver,
    const struct znetplay_tick_input *samples, size_t count)
{
    if (!driver || !driver->flight || (!samples && count) || count > ZNETPLAY_INPUT_BUNDLE_MAX)
        return ZNETPLAY_ERR_ARG;
    if (driver->needs_snapshot) return ZNETPLAY_ERR_NOT_FOUND;

    /* Stage the input metadata so a rejected bundle cannot partially confirm. */
    struct znetplay_rollback staged = driver->rollback;
    uint32_t rewind = UINT32_MAX;
    enum znetplay_status status = predict_validate_samples(&staged, samples, count);
    if (status != ZNETPLAY_OK) return status;
    status = predict_confirm(&staged, samples, count, &rewind);
    if (status == ZNETPLAY_ERR_NOT_FOUND) driver->needs_snapshot = true;
    if (status != ZNETPLAY_OK) return status;

    driver->rollback = staged;
    if (rewind != UINT32_MAX && !predict_replay(driver, rewind)) {
        driver->needs_snapshot = true;
        return ZNETPLAY_ERR_NOT_FOUND;
    }

    predict_emit_confirmed(driver);
    return ZNETPLAY_OK;
}

static uint32_t predict_image_word(const uint8_t *image)
{
    return (uint32_t)image[0] | ((uint32_t)image[1] << 8) |
           ((uint32_t)image[2] << 16) | ((uint32_t)image[3] << 24);
}

static bool predict_image_matches(const struct fly_config *config,
    uint32_t next_tick, const uint8_t *image, size_t bytes)
{
    /* B02 revision 1 starts with magic, revision, config and next tick,
     * then two pilot records of 20 bytes each (pending flag at offset 8).
     * Check identity and tick before the transactional checkpoint loader
     * can replace the live world. The loader checks the complete format. */
    static_assert(FLY_CHECKPOINT_REVISION == 1);
    return bytes >= 68 &&
           predict_image_word(image + 8) == config->simulation_revision &&
           predict_image_word(image + 12) == config->seed &&
           predict_image_word(image + 16) == config->epoch &&
           predict_image_word(image + 20) == config->host_slot &&
           predict_image_word(image + 24) == next_tick &&
           !predict_image_word(image + 36) && !predict_image_word(image + 56);
}

enum znetplay_status fly_predict_recover(struct fly_predict *driver,
    uint32_t tick, const void *image, size_t bytes)
{
    if (!driver || !driver->flight || !image || tick == UINT32_MAX)
        return ZNETPLAY_ERR_ARG;
    struct znetplay_rollback *ring = &driver->rollback;
    if ((ring->has_confirmed_tick && tick < ring->confirmed_tick) ||
        (ring->has_snapshot && tick <= ring->snapshot_tick))
        return ZNETPLAY_ERR_ORDER;
    if (!predict_image_fits(ring->state_size, bytes)) return ZNETPLAY_ERR_CAPACITY;
    if (!predict_image_matches(&driver->flight->session.state.config, tick + 1, image, bytes) ||
        !fly_checkpoint_load(driver->flight, image, bytes))
        return ZNETPLAY_ERR_WIRE;

    memcpy(driver->scratch, &bytes, sizeof(bytes));
    memcpy(driver->scratch + sizeof(bytes), image, bytes);
    memset(driver->scratch + sizeof(bytes) + bytes, 0, ring->state_size - sizeof(bytes) - bytes);
    enum znetplay_status status = znetplay_rollback_recover_snapshot(
        ring, tick, driver->scratch, ring->state_size);
    if (status != ZNETPLAY_OK) return status;
    driver->next_effect_tick = tick + 1;
    driver->needs_snapshot = false;
    return ZNETPLAY_OK;
}
