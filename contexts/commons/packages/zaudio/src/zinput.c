/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: deterministic action-map input, recording and replay. */

#include "zaudio/zaudio.h"

#include <math.h>
#include <string.h>

bool zinput_init(zinput_state *state)
{
    if (!state)
        return false;
    memset(state, 0, sizeof(*state));
    for (uint32_t i = 0; i < ZINPUT_MAX_ACTIONS; i++) {
        state->action_key[i] = -1;
        state->action_axis[i] = -1;
    }
    return true;
}

static bool valid_action(const zinput_state *state, uint32_t action_id)
{
    return state && action_id < ZINPUT_MAX_ACTIONS;
}

bool zinput_bind_key(zinput_state *state, uint32_t action_id,
                     uint32_t key_code)
{
    if (!valid_action(state, action_id) || key_code >= ZINPUT_MAX_KEYS)
        return false;
    state->action_key[action_id] = (int16_t)key_code;
    return true;
}

bool zinput_bind_axis(zinput_state *state, uint32_t action_id,
                      uint32_t axis_id, float deadzone, float scale)
{
    if (!valid_action(state, action_id) || axis_id >= ZINPUT_MAX_AXES)
        return false;
    /* deadzone == 1 would make the normalization denominator zero. */
    if (!isfinite(deadzone) || deadzone < 0.0f || !(deadzone < 1.0f) ||
        !isfinite(scale))
        return false;
    state->action_axis[action_id] = (int16_t)axis_id;
    state->action_deadzone[action_id] = deadzone;
    state->action_scale[action_id] = scale;
    return true;
}

void zinput_begin_frame(zinput_state *state)
{
    if (!state)
        return;
    for (uint32_t i = 0; i < ZINPUT_MAX_ACTIONS; i++)
        state->previous_down[i] = zinput_down(state, i);
}

bool zinput_feed_key(zinput_state *state, uint32_t key_code, bool down)
{
    if (!state || key_code >= ZINPUT_MAX_KEYS)
        return false;
    state->keys[key_code] = down;
    return true;
}

bool zinput_feed_axis(zinput_state *state, uint32_t axis_id, float value)
{
    if (!state || axis_id >= ZINPUT_MAX_AXES || !isfinite(value))
        return false;
    state->axes[axis_id] = value;
    return true;
}

bool zinput_down(const zinput_state *state, uint32_t action_id)
{
    if (!valid_action(state, action_id) || state->action_key[action_id] < 0)
        return false;
    return state->keys[(uint16_t)state->action_key[action_id]];
}

bool zinput_pressed(const zinput_state *state, uint32_t action_id)
{
    return valid_action(state, action_id) && zinput_down(state, action_id) &&
           !state->previous_down[action_id];
}

bool zinput_released(const zinput_state *state, uint32_t action_id)
{
    return valid_action(state, action_id) && !zinput_down(state, action_id) &&
           state->previous_down[action_id];
}

float zinput_axis(const zinput_state *state, uint32_t action_id)
{
    if (!valid_action(state, action_id) || state->action_axis[action_id] < 0)
        return 0.0f;
    float value = state->axes[(uint16_t)state->action_axis[action_id]];
    double magnitude = fabs((double)value);
    double deadzone = (double)state->action_deadzone[action_id];
    double scaled;
    if (magnitude <= deadzone || !(deadzone < 1.0))
        return 0.0f;
    /* Double keeps FLT_MAX / (1 - deadzone) * 0 from becoming Inf * 0. */
    scaled = (magnitude - deadzone) / (1.0 - deadzone);
    scaled *= (double)state->action_scale[action_id];
    if (value < 0.0f)
        scaled = -scaled;
    if (scaled > 1.0)
        return 1.0f;
    if (scaled < -1.0)
        return -1.0f;
    if (!isfinite(scaled))
        return 0.0f;
    return (float)scaled;
}

bool zinput_recorder_init(zinput_recorder *recorder,
                          struct zinput_frame *events, size_t capacity)
{
    if (!recorder)
        return false;
    memset(recorder, 0, sizeof(*recorder));
    if (!events || !capacity)
        return false;
    recorder->events = events;
    recorder->capacity = capacity;
    return true;
}

bool zinput_record_frame(zinput_recorder *recorder, uint64_t tick,
                         const zinput_state *state)
{
    if (!recorder || !recorder->events || !state ||
        recorder->count >= recorder->capacity)
        return false;
    if (recorder->count && tick <= recorder->events[recorder->count - 1u].tick)
        return false;
    struct zinput_frame *frame = &recorder->events[recorder->count];
    memset(frame, 0, sizeof(*frame));
    frame->tick = tick;
    memcpy(frame->keys, state->keys, sizeof(frame->keys));
    memcpy(frame->previous_down, state->previous_down,
           sizeof(frame->previous_down));
    memcpy(frame->axes, state->axes, sizeof(frame->axes));
    recorder->count++;
    return true;
}

bool zinput_replay_tick(const zinput_recorder *recorder, uint64_t tick,
                        zinput_state *state)
{
    if (!recorder || !recorder->events || !state)
        return false;
    size_t low = 0;
    size_t high = recorder->count;
    while (low < high) {
        size_t middle = low + (high - low) / 2u;
        if (recorder->events[middle].tick < tick)
            low = middle + 1u;
        else
            high = middle;
    }
    if (low >= recorder->count || recorder->events[low].tick != tick)
        return false;
    const struct zinput_frame *frame = &recorder->events[low];
    memcpy(state->keys, frame->keys, sizeof(state->keys));
    memcpy(state->previous_down, frame->previous_down,
           sizeof(state->previous_down));
    memcpy(state->axes, frame->axes, sizeof(state->axes));
    return true;
}

static void checksum_byte(uint64_t *hash, uint8_t byte)
{
    *hash ^= byte;
    *hash *= UINT64_C(1099511628211);
}

static void checksum_u64(uint64_t *hash, uint64_t value)
{
    for (uint32_t i = 0; i < 8; i++)
        checksum_byte(hash, (uint8_t)(value >> (i * 8u)));
}

static void checksum_float(uint64_t *hash, float value)
{
    uint32_t bits;
    memcpy(&bits, &value, sizeof(bits));
    checksum_u64(hash, bits);
}

uint64_t zinput_log_checksum(const zinput_recorder *recorder)
{
    if (!recorder)
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < recorder->count; i++) {
        const struct zinput_frame *frame = &recorder->events[i];
        checksum_u64(&hash, frame->tick);
        for (size_t k = 0; k < ZINPUT_MAX_KEYS; k++)
            checksum_byte(&hash, frame->keys[k] ? 1u : 0u);
        for (size_t a = 0; a < ZINPUT_MAX_ACTIONS; a++)
            checksum_byte(&hash, frame->previous_down[a] ? 1u : 0u);
        for (size_t a = 0; a < ZINPUT_MAX_AXES; a++)
            checksum_float(&hash, frame->axes[a]);
    }
    return hash;
}
