/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Deterministic rollback / prediction ring buffer with caller-owned
 * state checkpoints and misprediction detection. */

#include "znetplay/znetplay.h"

#include <string.h>

/* ── Internal Ring Helpers ───────────────────────────────────────────── */

static bool tick_evicted(const struct znetplay_rollback *rb, uint32_t tick)
{
    if (rb->has_snapshot && tick < rb->snapshot_tick) return true;
    if (!rb->has_current_tick) return false;
    return tick < rb->current_tick &&
           (rb->current_tick - tick) >= rb->max_rollback_ticks;
}

static bool tick_too_far_ahead(const struct znetplay_rollback *rb, uint32_t tick)
{
    if (!rb->has_current_tick) return false;
    return tick > rb->current_tick &&
           (tick - rb->current_tick) >= rb->max_rollback_ticks;
}

static void record_evicted_confirmations(struct znetplay_rollback *rb,
                                         const struct znetplay_tick_slot *old)
{
    for (uint32_t p = 0u; p < rb->player_count; ++p) {
        if (!old->input_confirmed[p]) continue;
        if (!rb->has_evicted_confirmed[p] ||
            old->tick >= rb->evicted_confirmed_tick[p]) {
            rb->evicted_confirmed_input[p] = old->confirmed_input[p];
            rb->evicted_confirmed_tick[p] = old->tick;
            rb->has_evicted_confirmed[p] = true;
        }
    }
}

static bool can_evict_slot(const struct znetplay_rollback *rb, uint32_t tick,
                           bool allow_evict)
{
    if (!allow_evict) return false;
    if (rb->has_current_tick && tick > rb->current_tick &&
        tick - rb->current_tick > 1u)
        return false;
    return true;
}

static struct znetplay_tick_slot *acquire_slot(struct znetplay_rollback *rb,
                                               uint32_t tick, bool allow_evict,
                                               enum znetplay_status *out_err)
{
    if (tick_evicted(rb, tick)) {
        *out_err = ZNETPLAY_ERR_NOT_FOUND;
        return NULL;
    }
    if (tick_too_far_ahead(rb, tick) && !can_evict_slot(rb, tick, allow_evict)) {
        *out_err = ZNETPLAY_ERR_CAPACITY;
        return NULL;
    }
    uint32_t idx = tick % rb->max_rollback_ticks;
    struct znetplay_tick_slot *slot = &rb->slots[idx];
    if (slot->occupied && slot->tick != tick) {
        if (slot->tick > tick) {
            *out_err = ZNETPLAY_ERR_NOT_FOUND;
            return NULL;
        }
        if (!can_evict_slot(rb, tick, allow_evict)) {
            *out_err = ZNETPLAY_ERR_CAPACITY;
            return NULL;
        }
        record_evicted_confirmations(rb, slot);
        memset(slot, 0, sizeof(*slot));
    }
    slot->occupied = true;
    slot->tick = tick;
    *out_err = ZNETPLAY_OK;
    return slot;
}

static bool slot_all_confirmed(const struct znetplay_rollback *rb,
                               const struct znetplay_tick_slot *slot)
{
    for (uint32_t p = 0u; p < rb->player_count; ++p) {
        if (!slot->input_confirmed[p]) return false;
    }
    return true;
}

static void advance_confirmed_tick(struct znetplay_rollback *rb)
{
    if (rb->has_confirmed_tick && rb->confirmed_tick == UINT32_MAX) return;
    uint32_t next = rb->has_confirmed_tick ? (rb->confirmed_tick + 1u) : 0u;
    for (uint32_t steps = 0u; steps < rb->max_rollback_ticks; ++steps) {
        uint32_t idx = next % rb->max_rollback_ticks;
        const struct znetplay_tick_slot *slot = &rb->slots[idx];
        if (!slot->occupied || slot->tick != next || !slot_all_confirmed(rb, slot))
            break;
        rb->confirmed_tick = next;
        rb->has_confirmed_tick = true;
        if (next == UINT32_MAX) break;
        next++;
    }
}

static void update_last_confirmed(struct znetplay_rollback *rb,
                                  uint32_t player, uint32_t tick,
                                  znetplay_input_t input)
{
    if (!rb->has_last_confirmed[player] ||
        tick >= rb->last_confirmed_tick[player]) {
        rb->last_confirmed_input[player] = input;
        rb->last_confirmed_tick[player] = tick;
        rb->has_last_confirmed[player] = true;
    }
}

/* Return the latest confirmed input for `player` at a tick <= `tick`.
 * Ignore out-of-order future confirmations (> tick). */
static znetplay_input_t latest_confirmed_at_or_before(
    const struct znetplay_rollback *rb, uint32_t player, uint32_t tick)
{
    bool found = false;
    uint32_t best_tick = 0u;
    znetplay_input_t best_val = 0u;

    for (uint32_t i = 0u; i < rb->max_rollback_ticks; ++i) {
        const struct znetplay_tick_slot *s = &rb->slots[i];
        if (!s->occupied || s->tick > tick || !s->input_confirmed[player])
            continue;
        if (!found || s->tick >= best_tick) {
            found = true;
            best_tick = s->tick;
            best_val = s->confirmed_input[player];
        }
    }
    if (found) return best_val;
    if (rb->has_evicted_confirmed[player] &&
        rb->evicted_confirmed_tick[player] <= tick)
        return rb->evicted_confirmed_input[player];
    return 0u;
}

static uint8_t *state_slot_ptr(const struct znetplay_rollback *rb, uint32_t tick)
{
    size_t idx = (size_t)(tick % rb->max_rollback_ticks);
    return rb->state_storage + idx * rb->state_size;
}

/* ── Public Rollback API ─────────────────────────────────────────────── */

enum znetplay_status znetplay_rollback_init(
    struct znetplay_rollback *rb, uint32_t max_rollback_ticks,
    uint32_t player_count, uint32_t local_player, void *state_storage,
    size_t state_storage_bytes, size_t state_size)
{
    if (!rb || !state_storage || state_size == 0u) return ZNETPLAY_ERR_ARG;
    if (max_rollback_ticks == 0u ||
        max_rollback_ticks > ZNETPLAY_MAX_ROLLBACK_TICKS)
        return ZNETPLAY_ERR_ARG;
    if (player_count == 0u || player_count > ZNETPLAY_MAX_PLAYERS ||
        local_player >= player_count)
        return ZNETPLAY_ERR_ARG;
    if (state_storage_bytes / (size_t)max_rollback_ticks < state_size)
        return ZNETPLAY_ERR_CAPACITY;

    memset(rb, 0, sizeof(*rb));
    memset(state_storage, 0, (size_t)max_rollback_ticks * state_size);
    rb->max_rollback_ticks = max_rollback_ticks;
    rb->player_count = player_count;
    rb->local_player = local_player;
    rb->state_size = state_size;
    rb->state_storage = (uint8_t *)state_storage;
    return ZNETPLAY_OK;
}

enum znetplay_status znetplay_rollback_save_state(
    struct znetplay_rollback *rb, uint32_t tick, const void *state,
    size_t state_size)
{
    if (!rb || !state || !rb->state_storage || state_size != rb->state_size)
        return ZNETPLAY_ERR_ARG;
    if (rb->has_snapshot && tick == rb->snapshot_tick)
        return ZNETPLAY_ERR_NOT_FOUND;

    enum znetplay_status err = ZNETPLAY_OK;
    struct znetplay_tick_slot *slot = acquire_slot(rb, tick, true, &err);
    if (!slot) return err;

    memcpy(state_slot_ptr(rb, tick), state, state_size);
    slot->has_state = true;
    return ZNETPLAY_OK;
}

enum znetplay_status znetplay_rollback_load_state(
    const struct znetplay_rollback *rb, uint32_t tick, void *out_state,
    size_t out_size)
{
    if (!rb || !out_state || !rb->state_storage || out_size != rb->state_size)
        return ZNETPLAY_ERR_ARG;
    if (tick_evicted(rb, tick)) return ZNETPLAY_ERR_NOT_FOUND;

    uint32_t idx = tick % rb->max_rollback_ticks;
    const struct znetplay_tick_slot *slot = &rb->slots[idx];
    if (!slot->occupied || slot->tick != tick || !slot->has_state)
        return ZNETPLAY_ERR_NOT_FOUND;

    memcpy(out_state, state_slot_ptr(rb, tick), out_size);
    return ZNETPLAY_OK;
}

enum znetplay_status znetplay_rollback_record_local_input(
    struct znetplay_rollback *rb, uint32_t tick, znetplay_input_t input)
{
    if (!rb || !rb->state_storage) return ZNETPLAY_ERR_ARG;
    if (rb->has_snapshot && tick == rb->snapshot_tick)
        return ZNETPLAY_ERR_NOT_FOUND;

    enum znetplay_status err = ZNETPLAY_OK;
    struct znetplay_tick_slot *slot = acquire_slot(rb, tick, true, &err);
    if (!slot) return err;

    uint32_t p = rb->local_player;
    slot->confirmed_input[p] = input;
    slot->input_confirmed[p] = true;
    update_last_confirmed(rb, p, tick, input);

    if (!rb->has_current_tick || tick > rb->current_tick) {
        rb->current_tick = tick;
        rb->has_current_tick = true;
    }
    advance_confirmed_tick(rb);
    return ZNETPLAY_OK;
}

enum znetplay_status znetplay_rollback_get_input(
    struct znetplay_rollback *rb, uint32_t tick, uint32_t player,
    znetplay_input_t *out_input, bool *out_is_predicted)
{
    if (!rb || !out_input || !rb->state_storage || player >= rb->player_count)
        return ZNETPLAY_ERR_ARG;
    if (tick_evicted(rb, tick) || (rb->has_snapshot && tick == rb->snapshot_tick))
        return ZNETPLAY_ERR_NOT_FOUND;

    uint32_t idx = tick % rb->max_rollback_ticks;
    struct znetplay_tick_slot *slot = &rb->slots[idx];
    if (slot->occupied && slot->tick == tick && slot->input_confirmed[player]) {
        *out_input = slot->confirmed_input[player];
        if (out_is_predicted) *out_is_predicted = false;
        return ZNETPLAY_OK;
    }

    /* Read-only on unallocated/aliased future ticks so active historical
     * checkpoints are never zeroed or evicted by sampling ahead. */
    znetplay_input_t pred = latest_confirmed_at_or_before(rb, player, tick);
    if (slot->occupied && slot->tick == tick) {
        slot->predicted_input[player] = pred;
        slot->input_predicted[player] = true;
    }
    *out_input = pred;
    if (out_is_predicted) *out_is_predicted = true;
    return ZNETPLAY_OK;
}

static bool detect_misprediction(const struct znetplay_rollback *rb,
                                 const struct znetplay_tick_slot *slot,
                                 uint32_t tick, uint32_t player,
                                 znetplay_input_t input)
{
    if (!rb->has_current_tick || tick > rb->current_tick) return false;
    if (slot->input_predicted[player])
        return slot->predicted_input[player] != input;
    return latest_confirmed_at_or_before(rb, player, tick) != input;
}

enum znetplay_status znetplay_rollback_receive_remote_input(
    struct znetplay_rollback *rb, uint32_t tick, uint32_t player,
    znetplay_input_t input, struct znetplay_rollback_event *out_event)
{
    if (!rb || !rb->state_storage || player >= rb->player_count ||
        player == rb->local_player)
        return ZNETPLAY_ERR_ARG;
    if (out_event) memset(out_event, 0, sizeof(*out_event));
    if (rb->has_snapshot && tick == rb->snapshot_tick)
        return ZNETPLAY_ERR_NOT_FOUND;

    enum znetplay_status err = ZNETPLAY_OK;
    struct znetplay_tick_slot *slot = acquire_slot(rb, tick, false, &err);
    if (!slot) return err;

    if (slot->input_confirmed[player]) {
        return (slot->confirmed_input[player] == input) ? ZNETPLAY_OK
                                                        : ZNETPLAY_ERR_WIRE;
    }

    bool mispred = detect_misprediction(rb, slot, tick, player, input);
    slot->confirmed_input[player] = input;
    slot->input_confirmed[player] = true;
    update_last_confirmed(rb, player, tick, input);
    advance_confirmed_tick(rb);

    if (mispred) {
        rb->stats.misprediction_count++;
        rb->stats.rollback_count++;
        uint32_t depth = rb->current_tick - tick + 1u;
        if (depth > rb->stats.max_rollback_depth)
            rb->stats.max_rollback_depth = depth;
        if (out_event) {
            out_event->rollback_needed = true;
            out_event->resim_from_tick = tick;
        }
    }
    return ZNETPLAY_OK;
}

static void reset_snapshot_history(struct znetplay_rollback *rb, uint32_t tick)
{
    memset(rb->has_last_confirmed, 0, sizeof(rb->has_last_confirmed));
    memset(rb->has_evicted_confirmed, 0, sizeof(rb->has_evicted_confirmed));
    for (uint32_t i = 0; i < rb->max_rollback_ticks; ++i) {
        struct znetplay_tick_slot *slot = &rb->slots[i];
        if (!slot->occupied || slot->tick <= tick ||
            slot->tick - tick >= rb->max_rollback_ticks) {
            *slot = (struct znetplay_tick_slot){0};
            continue;
        }
        slot->has_state = false;
        memset(slot->input_predicted, 0, sizeof(slot->input_predicted));
        for (uint32_t p = 0; p < rb->player_count; ++p) {
            if (slot->input_confirmed[p])
                update_last_confirmed(rb, p, slot->tick, slot->confirmed_input[p]);
        }
    }
}

enum znetplay_status znetplay_rollback_recover_snapshot(
    struct znetplay_rollback *rb, uint32_t authoritative_tick, const void *state,
    size_t state_size)
{
    if (!rb || !state || !rb->state_storage || state_size != rb->state_size ||
        authoritative_tick == UINT32_MAX)
        return ZNETPLAY_ERR_ARG;
    if (rb->has_confirmed_tick && authoritative_tick < rb->confirmed_tick)
        return ZNETPLAY_ERR_ORDER;

    memmove(state_slot_ptr(rb, authoritative_tick), state, state_size);
    reset_snapshot_history(rb, authoritative_tick);
    rb->slots[authoritative_tick % rb->max_rollback_ticks] =
        (struct znetplay_tick_slot){.tick = authoritative_tick,
                                   .occupied = true, .has_state = true};
    rb->snapshot_tick = authoritative_tick;
    rb->has_snapshot = true;
    rb->current_tick = authoritative_tick;
    rb->has_current_tick = true;
    rb->confirmed_tick = authoritative_tick;
    rb->has_confirmed_tick = true;
    rb->stats.recovery_count++;
    return ZNETPLAY_OK;
}

enum znetplay_status znetplay_rollback_get_stats(
    const struct znetplay_rollback *rb, struct znetplay_rollback_stats *out)
{
    if (!rb || !rb->state_storage || !out) return ZNETPLAY_ERR_ARG;
    *out = rb->stats;
    out->confirmed_tick = rb->confirmed_tick;
    out->has_confirmed_tick = rb->has_confirmed_tick;
    return ZNETPLAY_OK;
}
