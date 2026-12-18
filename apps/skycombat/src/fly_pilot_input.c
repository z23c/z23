/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/fly_pilot_input.h"

#include <math.h>
#include <string.h>

enum {
    FLY_VERTICAL_SHIFT = 16,
    FLY_HELD_SHIFT = 48,
    FLY_EDGE_SHIFT = 56,
    FLY_AXIS_MAX = INT16_MAX,
    FLY_HELD_MASK = FLY_PILOT_THROTTLE | FLY_PILOT_GUNS,
    FLY_EDGE_MASK = FLY_PILOT_BOOST | FLY_PILOT_MISSILE |
                    FLY_PILOT_ROLL_LEFT | FLY_PILOT_ROLL_RIGHT,
};

#define FLY_PILOT_VALID_BITS (UINT64_C(0xffffffff) | \
                            ((uint64_t)FLY_HELD_MASK << FLY_HELD_SHIFT) | \
                            ((uint64_t)FLY_EDGE_MASK << FLY_EDGE_SHIFT))

static_assert(FLY_SIM_REVISION == 1);
static_assert(ZNETPLAY_INPUT_BUNDLE_MAX == 8u);

static uint16_t fly_quantize_axis(float axis)
{
    if (axis >= 1.0f) return FLY_AXIS_MAX;
    if (axis <= -1.0f) return (uint16_t)-FLY_AXIS_MAX;
    /* Double keeps the float-by-int16 product exact before rounding. */
    double scaled = (double)axis * FLY_AXIS_MAX;
    return (uint16_t)(int32_t)(scaled + (scaled < 0.0 ? -0.5 : 0.5));
}

static float fly_expand_axis(uint16_t bits)
{
    int32_t axis = bits;
    if (axis > FLY_AXIS_MAX) axis -= 65536;
    return (float)axis / FLY_AXIS_MAX;
}

static bool fly_pilot_word_valid(znetplay_input_t input)
{
    return !(input & ~FLY_PILOT_VALID_BITS) &&
           (uint16_t)input != UINT16_C(0x8000) &&
           (uint16_t)(input >> FLY_VERTICAL_SHIFT) != UINT16_C(0x8000);
}

enum fly_result fly_pilot_pack(const struct fly_pilot_controls *controls,
                              znetplay_input_t *out)
{
    if (!controls || !out || !isfinite(controls->lateral) ||
        !isfinite(controls->vertical) || (controls->held & ~FLY_HELD_MASK) ||
        (controls->edges & ~FLY_EDGE_MASK))
        return FLY_INVALID_INPUT;

    *out = (uint64_t)fly_quantize_axis(controls->lateral) |
           ((uint64_t)fly_quantize_axis(controls->vertical) << FLY_VERTICAL_SHIFT) |
           ((uint64_t)controls->held << FLY_HELD_SHIFT) |
           ((uint64_t)controls->edges << FLY_EDGE_SHIFT);
    return FLY_OK;
}

enum fly_result fly_pilot_unpack(znetplay_input_t input,
                                struct fly_pilot_controls *out)
{
    if (!out || !fly_pilot_word_valid(input)) return FLY_INVALID_INPUT;
    *out = (struct fly_pilot_controls){
        .lateral = fly_expand_axis((uint16_t)input),
        .vertical = fly_expand_axis((uint16_t)(input >> FLY_VERTICAL_SHIFT)),
        .held = (uint8_t)(input >> FLY_HELD_SHIFT),
        .edges = (uint8_t)(input >> FLY_EDGE_SHIFT),
    };
    return FLY_OK;
}

znetplay_input_t fly_pilot_predict(znetplay_input_t prior)
{
    return prior & (UINT64_MAX >> 8);
}

enum fly_result fly_pilot_record(struct fly_pilot_history *history, uint32_t slot,
                                uint32_t tick, znetplay_input_t input)
{
    if (!history || !fly_pilot_word_valid(input)) return FLY_INVALID_INPUT;
    if (slot >= FLY_PILOT_SLOTS) return FLY_STALE_SLOT;
    if (tick == UINT32_MAX) return FLY_TICK_EXHAUSTED;

    struct znetplay_input_bundle *bundle = &history->recent[slot];
    if (bundle->count && tick != bundle->inputs[bundle->count - 1u].tick + 1u)
        return FLY_INVALID_INPUT;
    if (bundle->count == ZNETPLAY_INPUT_BUNDLE_MAX) {
        memmove(bundle->inputs, bundle->inputs + 1,
                (ZNETPLAY_INPUT_BUNDLE_MAX - 1u) * sizeof(bundle->inputs[0]));
        --bundle->count;
    }
    bundle->inputs[bundle->count++] = (struct znetplay_tick_input){tick, input};
    return FLY_OK;
}

enum znetplay_status fly_pilot_encode(const struct fly_pilot_history *history,
                                     uint32_t slot, uint32_t confirmed_tick,
                                     const uint64_t *state_hash, uint8_t *packet,
                                     size_t capacity, size_t *len)
{
    if (!history || slot >= FLY_PILOT_SLOTS) return ZNETPLAY_ERR_ARG;
    struct znetplay_input_bundle bundle = history->recent[slot];
    bundle.confirmed_tick = confirmed_tick;
    bundle.has_state_hash = state_hash != NULL;
    if (state_hash) bundle.state_hash = *state_hash;
    return znetplay_input_bundle_encode(&bundle, packet, capacity, len);
}

enum fly_result fly_pilot_receive(struct fly_pilot_delivery *cursor, uint32_t slot,
                                 const uint8_t *packet, size_t len,
                                 struct znetplay_input_bundle *out)
{
    if (!cursor || !out) return FLY_INVALID_INPUT;
    if (slot >= FLY_PILOT_SLOTS) return FLY_STALE_SLOT;
    struct znetplay_input_bundle received;
    if (znetplay_input_bundle_decode(packet, len, &received) != ZNETPLAY_OK)
        return FLY_INVALID_INPUT;

    uint32_t next = cursor->next_tick[slot];
    struct znetplay_input_bundle pending = {
        .confirmed_tick = received.confirmed_tick,
        .has_state_hash = received.has_state_hash,
        .state_hash = received.state_hash,
    };
    for (size_t i = 0; i < received.count; ++i) {
        struct znetplay_tick_input sample = received.inputs[i];
        if (sample.tick == UINT32_MAX) return FLY_TICK_EXHAUSTED;
        if (!fly_pilot_word_valid(sample.input)) return FLY_INVALID_INPUT;
        if (sample.tick < next) continue;
        if (sample.tick > next) return FLY_PREREQUISITE;
        pending.inputs[pending.count++] = sample;
        ++next;
    }
    cursor->next_tick[slot] = next;
    *out = pending;
    return FLY_OK;
}
