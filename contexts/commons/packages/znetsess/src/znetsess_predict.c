/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znetsess_internal.h"

#include <float.h>
#include <math.h>

static bool prediction_shape_ok(const struct znetsess_prediction *prediction)
{
    return prediction && prediction->frames && prediction->capacity &&
           prediction->capacity <= ZNETSESS_MAX_INPUTS &&
           prediction->head < prediction->capacity &&
           prediction->count <= prediction->capacity &&
           isfinite(prediction->epsilon) && prediction->epsilon >= 0.0 &&
           prediction->max_rollback_ticks <= ZNETSESS_MAX_INPUTS;
}

static size_t physical_slot(const struct znetsess_prediction *prediction,
                            size_t logical)
{
    return (prediction->head + logical) % prediction->capacity;
}

static bool prediction_history_ok(const struct znetsess_prediction *prediction)
{
    uint64_t tick = 0, sequence = 0;
    if (!prediction->primed)
        return prediction->count == 0;
    if (!zns_entity_ok(&prediction->predicted) || !prediction->next_tick ||
        !prediction->next_sequence)
        return false;
    for (size_t i = 0; i < prediction->count; ++i) {
        const struct znetsess_input_frame *frame =
            &prediction->frames[physical_slot(prediction, i)];
        if (!zns_entity_ok(&frame->predicted) ||
            (i && (frame->tick <= tick || frame->sequence <= sequence)))
            return false;
        tick = frame->tick;
        sequence = frame->sequence;
    }
    return !prediction->count ||
           (prediction->next_tick == tick + 1 &&
            prediction->next_sequence == sequence + 1);
}

bool zns_prediction_ok(const struct znetsess_prediction *prediction)
{
    return prediction_shape_ok(prediction) && prediction_history_ok(prediction);
}

bool znetsess_prediction_init(struct znetsess_prediction *prediction,
                              struct znetsess_input_frame *frames,
                              size_t capacity, double epsilon,
                              uint32_t max_rollback_ticks)
{
    size_t bytes;
    if (!prediction || capacity > ZNETSESS_MAX_INPUTS ||
        max_rollback_ticks > ZNETSESS_MAX_INPUTS || !isfinite(epsilon) ||
        epsilon < 0.0 ||
        !zns_storage_size(frames, capacity, sizeof *frames, &bytes) ||
        zns_overlap(prediction, sizeof *prediction, frames, bytes))
        return false;
    *prediction = (struct znetsess_prediction){
        .frames = frames, .capacity = capacity, .epsilon = epsilon,
        .max_rollback_ticks = max_rollback_ticks
    };
    return true;
}

static bool step_axis(float position, float velocity, int32_t move,
                      float *next_position, float *next_velocity)
{
    double v = (double)velocity + move;
    double p = (double)position + v;
    if (!isfinite(v) || !isfinite(p) || v > FLT_MAX || v < -FLT_MAX ||
        p > FLT_MAX || p < -FLT_MAX)
        return false;
    *next_position = (float)p;
    *next_velocity = (float)v;
    return true;
}

bool znetsess_step(const struct znetsess_entity *state,
                   const struct znetsess_input *input,
                   struct znetsess_entity *next)
{
    struct znetsess_entity result;
    if (!zns_entity_ok(state) || !input || !next)
        return false;
    result = *state;
    if (!step_axis(state->position.x, state->velocity.x, input->move_x,
                   &result.position.x, &result.velocity.x) ||
        !step_axis(state->position.y, state->velocity.y, input->move_y,
                   &result.position.y, &result.velocity.y) ||
        !step_axis(state->position.z, state->velocity.z, input->move_z,
                   &result.position.z, &result.velocity.z))
        return false;
    result.flags = input->flags;
    *next = result;
    return true;
}

bool znetsess_prediction_reset(struct znetsess_prediction *prediction,
                               uint64_t initial_tick,
                               const struct znetsess_entity *initial_state)
{
    if (!zns_prediction_ok(prediction) || initial_tick == UINT64_MAX ||
        !zns_entity_ok(initial_state))
        return false;
    prediction->head = 0;
    prediction->count = 0;
    prediction->next_tick = initial_tick + 1;
    prediction->next_sequence = 1;
    prediction->rollback_count = 0;
    prediction->last_rollback_ticks = 0;
    prediction->predicted = *initial_state;
    prediction->primed = true;
    return true;
}

bool znetsess_prediction_push(struct znetsess_prediction *prediction,
                              uint64_t tick, uint64_t sequence,
                              const struct znetsess_input *input)
{
    struct znetsess_input_frame frame;
    size_t slot;
    if (!zns_prediction_ok(prediction) || !prediction->primed || !input ||
        prediction->count == prediction->capacity ||
        tick != prediction->next_tick || sequence != prediction->next_sequence ||
        tick == UINT64_MAX || sequence == UINT64_MAX)
        return false;
    frame = (struct znetsess_input_frame){
        .tick = tick, .sequence = sequence, .input = *input
    };
    if (!znetsess_step(&prediction->predicted, &frame.input, &frame.predicted))
        return false;
    slot = physical_slot(prediction, prediction->count);
    prediction->frames[slot] = frame;
    ++prediction->count;
    ++prediction->next_tick;
    ++prediction->next_sequence;
    prediction->predicted = frame.predicted;
    return true;
}

static size_t find_ack(const struct znetsess_prediction *prediction,
                       uint64_t tick, uint64_t sequence)
{
    for (size_t i = 0; i < prediction->count; ++i) {
        const struct znetsess_input_frame *frame =
            &prediction->frames[physical_slot(prediction, i)];
        if (frame->tick == tick && frame->sequence == sequence)
            return i;
    }
    return prediction->count;
}

static bool component_diverges(float a, float b, double epsilon)
{
    return fabs((double)a - b) > epsilon;
}

static bool diverges(const struct znetsess_prediction *prediction,
                     const struct znetsess_entity *predicted,
                     const struct znetsess_entity *authoritative)
{
    const double epsilon = prediction->epsilon;
    return predicted->flags != authoritative->flags ||
           component_diverges(predicted->position.x, authoritative->position.x, epsilon) ||
           component_diverges(predicted->position.y, authoritative->position.y, epsilon) ||
           component_diverges(predicted->position.z, authoritative->position.z, epsilon) ||
           component_diverges(predicted->velocity.x, authoritative->velocity.x, epsilon) ||
           component_diverges(predicted->velocity.y, authoritative->velocity.y, epsilon) ||
           component_diverges(predicted->velocity.z, authoritative->velocity.z, epsilon);
}

static bool replay_check(const struct znetsess_prediction *prediction,
                         size_t first, struct znetsess_entity *state)
{
    for (size_t i = first; i < prediction->count; ++i) {
        const struct znetsess_input_frame *frame =
            &prediction->frames[physical_slot(prediction, i)];
        if (!znetsess_step(state, &frame->input, state))
            return false;
    }
    return true;
}

static void replay_commit(struct znetsess_prediction *prediction,
                          size_t first, struct znetsess_entity *state)
{
    for (size_t i = first; i < prediction->count; ++i) {
        struct znetsess_input_frame *frame =
            &prediction->frames[physical_slot(prediction, i)];
        (void)znetsess_step(state, &frame->input, state);
        frame->predicted = *state;
    }
}

static void discard_acknowledged(struct znetsess_prediction *prediction,
                                 size_t ack)
{
    prediction->head = (prediction->head + ack + 1) % prediction->capacity;
    prediction->count -= ack + 1;
}

bool znetsess_prediction_reconcile(
    struct znetsess_prediction *prediction, uint64_t server_tick,
    uint64_t ack_sequence, const struct znetsess_entity *authoritative,
    struct znetsess_reconcile_report *report)
{
    size_t ack;
    uint64_t rollback;
    bool corrected;
    struct znetsess_entity state, base;
    struct znetsess_reconcile_report result = {0};
    if (!zns_prediction_ok(prediction) || !prediction->primed ||
        !zns_entity_ok(authoritative) ||
        authoritative->id != prediction->predicted.id ||
        authoritative->region_id != prediction->predicted.region_id)
        return false;
    state = *authoritative;
    base = state;
    ack = find_ack(prediction, server_tick, ack_sequence);
    if (ack == prediction->count)
        return false;
    rollback = prediction->next_tick - 1 - server_tick;
    corrected = diverges(prediction,
        &prediction->frames[physical_slot(prediction, ack)].predicted, &state);
    if (corrected && rollback > prediction->max_rollback_ticks)
        return false;
    if (corrected && !replay_check(prediction, ack + 1, &state))
        return false;
    if (corrected) {
        state = base;
        replay_commit(prediction, ack + 1, &state);
    }
    discard_acknowledged(prediction, ack);
    if (corrected) {
        prediction->predicted = state;
        prediction->last_rollback_ticks = rollback;
        if (prediction->rollback_count != UINT64_MAX)
            ++prediction->rollback_count;
        result.corrected = true;
        result.rollback_ticks = rollback;
        result.replayed_inputs = prediction->count;
    }
    if (report)
        *report = result;
    return true;
}
