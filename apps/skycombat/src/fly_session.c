/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/fly_session.h"

enum fly_result fly_init(struct fly_session *out, const struct fly_config *cfg)
{
    if (!out || !cfg || cfg->epoch == 0)
        return FLY_INVALID_INPUT;
    if (cfg->simulation_revision != FLY_SIM_REVISION)
        return FLY_BAD_REVISION;
    if (cfg->host_slot >= FLY_PILOT_SLOTS)
        return FLY_STALE_SLOT;

    *out = (struct fly_session){.state.config = *cfg};
    return FLY_OK;
}

enum fly_result fly_admit(struct fly_session *s, const struct fly_pilot_sample *sample)
{
    if (!s || !sample)
        return FLY_INVALID_INPUT;

    struct fly_observation *state = &s->state;
    if (state->config.epoch == 0)
        return FLY_PREREQUISITE;
    if (sample->epoch != state->config.epoch)
        return FLY_WRONG_EPOCH;
    if (sample->slot >= FLY_PILOT_SLOTS)
        return FLY_STALE_SLOT;
    if (state->tick == UINT32_MAX)
        return FLY_TICK_EXHAUSTED;
    if (sample->tick != state->tick)
        return FLY_PREREQUISITE;

    struct fly_pilot_input *input = &state->pending[sample->slot];
    if (input->present)
        return FLY_CAPACITY;

    *input = (struct fly_pilot_input){.actions = sample->actions, .present = true};
    return FLY_OK;
}

enum fly_result fly_step(struct fly_session *s, uint32_t expected_tick)
{
    if (!s)
        return FLY_INVALID_INPUT;

    struct fly_observation *state = &s->state;
    if (state->config.epoch == 0 || expected_tick != state->tick)
        return FLY_PREREQUISITE;
    if (state->tick == UINT32_MAX)
        return FLY_TICK_EXHAUSTED;

    for (unsigned slot = 0; slot < FLY_PILOT_SLOTS; ++slot)
        state->pending[slot] = (struct fly_pilot_input){0};
    state->confirmed_tick = state->tick;
    state->has_confirmed_tick = true;
    ++state->tick;
    return FLY_OK;
}

enum fly_result fly_inspect(const struct fly_session *s, struct fly_observation *out)
{
    if (!s || !out)
        return FLY_INVALID_INPUT;
    if (s->state.config.epoch == 0)
        return FLY_PREREQUISITE;

    *out = s->state;
    return FLY_OK;
}
