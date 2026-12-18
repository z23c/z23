/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

#undef NDEBUG
#include <assert.h>
#include <string.h>

static void check_poses(const scenario_frame *frame, const scenario_frame *plain,
                        const zag_runtime *runtime, unsigned tick)
{
    for (unsigned bone = ROOT; bone <= RIGHT_FOOT; ++bone) {
        assert(memcmp(&frame->local[bone], &plain->local[bone], sizeof(zanim_trs)) == 0);
        assert(memcmp(&frame->world[bone], &plain->world[bone], sizeof(zanim_trs)) == 0);
    }
    if (tick >= 15 && tick < 40) {
        const zag_clip *wave = &runtime->definition->clips[WAVE];
        double wave_phase = runtime->layer_phase[0];
        zanim_trs sample[BONES];
        assert(zanim_sample_clip(wave->channels, BONES, (float)(wave_phase * wave->duration),
                                 ZANIM_SAMPLE_CLAMP, sample) == 0);
        double phase = runtime->layer_phase[1];
        double breath = 0.0625 * (1 - fabs(2 * phase - 1));
        assert(fabs(frame->local[CHEST].t.y - plain->local[CHEST].t.y - breath) < 1e-6);
        assert(frame->local[ARM].r.z > 0.01f);
        assert(fabsf(frame->local[ARM].r.z - sample[ARM].r.z) < 1e-6f);
        assert(fabsf(frame->local[ARM].r.w - sample[ARM].r.w) < 1e-6f);
        assert(plain->local[ARM].r.z == 0);
    }
}

static void check_event(const zag_event *event, const zag_event *plain,
                        unsigned tick, size_t index)
{
    static const struct { unsigned tick, id; double time; } expected[] = {
        {14, FOOT_LEFT, 1.0 / 150}, {41, FOOT_RIGHT, 7.0 / 600},
        {64, FOOT_LEFT, 79.0 / 11000},
    };
    assert(index < sizeof(expected) / sizeof(*expected));
    assert(tick == expected[index].tick);
    assert(event->id == expected[index].id && event->track == 0);
    assert(fabs(event->time - expected[index].time) < 1e-12);
    assert(event->id == plain->id && event->track == plain->track && event->time == plain->time);
}

static void check_transition(const zag_runtime *runtime, unsigned tick, uint32_t previous,
                             unsigned *changes)
{
    static const uint32_t sequence[] = {IDLE, LOCOMOTION, JUMP, LAND, IDLE};
    if (tick == 10) assert(runtime->state == LOCOMOTION);
    if (tick == 65) {
        assert(previous == LOCOMOTION && runtime->state == JUMP);
        assert(runtime->fade_duration == 0.125);
    }
    if (runtime->state != previous) {
        ++*changes;
        assert(*changes < sizeof(sequence) / sizeof(*sequence));
        assert(runtime->state == sequence[*changes]);
    }
}

static void check_motion(const zag_runtime *runtime, const scenario_frame *frame, unsigned tick)
{
    if (runtime->state == LOCOMOTION)
        assert(runtime->layer_phase[0] == runtime->phase);
    if (tick == 39) {
        assert(fabs(runtime->phase - 41.0 / 60) < 1e-12);
        assert(frame->local[LEFT_LEG].t.z > 0);
    }
    if (tick == 51) {
        assert(fabs(runtime->phase - 13.0 / 12) < 1e-12);
        assert(frame->local[LEFT_LEG].t.z > 0);
    }
    if (tick == 57) {
        assert(fabs(runtime->phase - 23.0 / 20) < 1e-12);
        assert(frame->local[LEFT_LEG].t.x < scenario_bones[LEFT_LEG].bind.t.x);
    }
    if (tick == 64) {
        assert(frame->local[LEFT_LEG].t.x < scenario_bones[LEFT_LEG].bind.t.x);
        assert(frame->local[LEFT_LEG].t.z > 0);
    }
    if (tick == 65) assert(fabsf(frame->local[ROOT].t.y) < 0.01f);
    if (tick == 78) assert(frame->local[ROOT].t.y > 0.5f);
}

static void check_skinning(const scenario_frame *frame)
{
    const zsk_influence influence = {{HAND, 0, 0, 0}, {ZSK_WEIGHT_ONE, 0, 0, 0}};
    /* The bind-space hand origin is the sum of the chest, arm and hand offsets. */
    const zsk_vec3 bind = {0.625f, 0.75f, 0};
    const zsk_vec3 normal = {0, 1, 0};
    const zsk_rig rig = {frame->palette, BONES, &influence};
    const zsk_vertices vertex = {&bind, &normal, 1};
    zsk_vec3 deformed, deformed_normal;
    const zsk_output output = {&deformed, &deformed_normal};
    assert(zsk_skin_dqs(&rig, &vertex, &output) == ZSK_OK);
    assert(fabsf(deformed.x - frame->world[HAND].t.x) < 1e-6f);
    assert(fabsf(deformed.y - frame->world[HAND].t.y) < 1e-6f);
    assert(fabsf(deformed.z - frame->world[HAND].t.z) < 1e-6f);
}

static uint64_t run_scenario(const zag_definition *definition)
{
    zag_runtime runtime, plain;
    assert(zag_init(&runtime, definition) == ZCONTRACT_OK);
    assert(zag_init(&plain, definition) == ZCONTRACT_OK);
    assert(runtime.state == IDLE);
    scenario_frame frame, other;
    zag_output out = scenario_output(&frame);
    zag_output reference = scenario_output(&other);
    uint64_t digest = UINT64_C(14695981039346656037);
    size_t events = 0;
    unsigned changes = 0;
    for (unsigned tick = 0; tick < TICKS; ++tick) {
        uint32_t previous = runtime.state;
        if (tick == 65) {
            assert(runtime.fade_time > 0);
            assert(runtime.fade_time < runtime.fade_duration);
        }
        assert(scenario_drive(&runtime, tick, true));
        assert(scenario_drive(&plain, tick, false));
        assert(zag_step(&runtime, scenario_dt, &out) == ZCONTRACT_OK);
        assert(zag_step(&plain, scenario_dt, &reference) == ZCONTRACT_OK);
        assert(runtime.state == plain.state && runtime.phase == plain.phase);
        assert(out.event_count == reference.event_count);
        for (size_t e = 0; e < out.event_count; ++e)
            check_event(&out.events[e], &reference.events[e], tick, events++);
        check_transition(&runtime, tick, previous, &changes);
        check_poses(&frame, &other, &runtime, tick);
        check_motion(&runtime, &frame, tick);
        if (tick == 25) check_skinning(&frame);
        digest = scenario_digest(digest, &runtime, &out);
    }
    assert(events == 3 && changes == 4 && runtime.state == IDLE);
    return digest;
}

static void reject_bad_input(zag_definition definition)
{
    zag_runtime runtime;
    assert(zag_init(&runtime, &definition) == ZCONTRACT_OK);
    unsigned char snapshot[sizeof(runtime)];
    memcpy(snapshot, &runtime, sizeof(runtime));
    scenario_frame frame;
    memset(&frame, 0x5a, sizeof(frame));
    unsigned char output_snapshot[sizeof(frame)];
    memcpy(output_snapshot, &frame, sizeof(frame));
    zag_output out = scenario_output(&frame);
    out.event_count = 3;

    assert(zag_set_float(&runtime, SPEED, NAN) != ZCONTRACT_OK);
    assert(zag_step(&runtime, NAN, &out) != ZCONTRACT_OK);
    assert(out.event_count == 3);
    assert(memcmp(snapshot, &runtime, sizeof(runtime)) == 0);
    assert(memcmp(output_snapshot, &frame, sizeof(frame)) == 0);

    definition.initial = STATES;
    assert(zag_init(&runtime, &definition) != ZCONTRACT_OK);
    definition.initial = IDLE;
    zag_state invalid[STATES];
    memcpy(invalid, scenario_states, sizeof(invalid));
    definition.states = invalid;
    invalid[IDLE].parent = LOCOMOTION;
    invalid[LOCOMOTION].parent = IDLE;
    assert(zag_init(&runtime, &definition) != ZCONTRACT_OK);
}

static void reject_transition_cycle(zag_definition definition)
{
    const zag_transition cycle[] = {
        {IDLE, LOCOMOTION, 1, 0, -1, true, NULL, 0},
        {LOCOMOTION, IDLE, 1, 0, -1, true, NULL, 0},
    };
    definition.transitions = cycle;
    definition.transition_count = 2;
    zag_runtime runtime;
    assert(zag_init(&runtime, &definition) == ZCONTRACT_OK);
    scenario_frame frame;
    zag_output out = scenario_output(&frame);
    assert(zag_step(&runtime, scenario_dt, &out) == ZCONTRACT_CORRUPT);
    assert(runtime.state == IDLE && runtime.phase == 0 && out.event_count == 0);
}

static void check_inherited_transition(zag_definition definition)
{
    zag_state states[STATES];
    memcpy(states, scenario_states, sizeof(states));
    states[LOCOMOTION].parent = IDLE;
    const zag_transition transitions[] = {
        {LOCOMOTION, LAND, 1, 0, -1, true, scenario_jump_condition, 1},
        {IDLE, JUMP, 2, 0, -1, true, scenario_jump_condition, 1},
    };
    definition.states = states;
    definition.initial = LOCOMOTION;
    definition.transitions = transitions;
    definition.transition_count = 2;
    zag_runtime runtime;
    scenario_frame frame;
    zag_output out = scenario_output(&frame);
    assert(zag_init(&runtime, &definition) == ZCONTRACT_OK);
    assert(zag_set_trigger(&runtime, TAKEOFF) == ZCONTRACT_OK);
    assert(zag_step(&runtime, scenario_dt, &out) == ZCONTRACT_OK);
    assert(runtime.state == JUMP && runtime.values[TAKEOFF] == 0);
}

static void check_zero_time_interrupt(const zag_definition *definition)
{
    zag_runtime runtime;
    assert(zag_init(&runtime, definition) == ZCONTRACT_OK);
    scenario_frame frame;
    zag_output out = scenario_output(&frame);
    for (unsigned tick = 0; tick < 35; ++tick) {
        assert(scenario_drive(&runtime, tick, false));
        assert(zag_step(&runtime, scenario_dt, &out) == ZCONTRACT_OK);
    }
    assert(runtime.state == LOCOMOTION && runtime.fade_time < runtime.fade_duration);
    zanim_vec3 before = frame.local[LEFT_LEG].t;
    assert(before.z > 0);

    zag_runtime uninterrupted = runtime;
    assert(zag_set_float(&runtime, SIDE, 2.5) == ZCONTRACT_OK);
    assert(zag_set_trigger(&runtime, TAKEOFF) == ZCONTRACT_OK);
    assert(zag_step(&runtime, 0, &out) == ZCONTRACT_OK);
    assert(runtime.state == JUMP && runtime.fade_time == 0 && out.event_count == 0);
    zanim_vec3 after = frame.local[LEFT_LEG].t;
    assert(fabsf(before.x - after.x) < 1e-6f);
    assert(fabsf(before.y - after.y) < 1e-6f);
    assert(fabsf(before.z - after.z) < 1e-6f);
    const double interval = 0x1p-13;
    assert(zag_step(&runtime, interval, &out) == ZCONTRACT_OK);
    double incoming_velocity = (frame.local[LEFT_LEG].t.z - after.z) / interval;
    assert(zag_step(&uninterrupted, interval, &out) == ZCONTRACT_OK);
    double outgoing_velocity = (frame.local[LEFT_LEG].t.z - before.z) / interval;
    assert(fabs(incoming_velocity - outgoing_velocity) < 0.03);
}

static void check_long_step_markers(zag_definition definition)
{
    /* The first eighth of a second belongs to IDLE. Start the gait afterward. */
    const zag_transition transition = {IDLE, LOCOMOTION, 1, 0, 0.125, true, NULL, 0};
    definition.transitions = &transition;
    definition.transition_count = 1;
    definition.layer_count = 0;
    zag_runtime runtime;
    assert(zag_init(&runtime, &definition) == ZCONTRACT_OK);
    assert(zag_set_float(&runtime, SPEED, 2.5) == ZCONTRACT_OK);
    scenario_frame frame;
    memset(&frame, 0x5a, sizeof(frame));
    unsigned char before[sizeof(frame)], before_runtime[sizeof(runtime)];
    memcpy(before, &frame, sizeof(frame));
    memcpy(before_runtime, &runtime, sizeof(runtime));
    zag_output out = scenario_output(&frame);
    out.event_count = 3;
    out.event_capacity = 4;
    assert(zag_step(&runtime, 2.5, &out) == ZCONTRACT_CAPACITY);
    assert(out.event_count == 3);
    assert(memcmp(before, &frame, sizeof(frame)) == 0);
    assert(memcmp(before_runtime, &runtime, sizeof(runtime)) == 0);

    out.event_capacity = 8;
    assert(zag_step(&runtime, 2.5, &out) == ZCONTRACT_OK);
    assert(runtime.state == LOCOMOTION && out.event_count == 5);
    for (size_t e = 0; e < out.event_count; ++e) {
        assert(out.events[e].id == (e % 2 == 0 ? FOOT_LEFT : FOOT_RIGHT));
        assert(out.events[e].track == 0);
        assert(fabs(out.events[e].time - (0.365 + (double)e * 0.5)) < 1e-12);
    }
}

int main(void)
{
    scenario_tracks tracks;
    scenario_make_tracks(&tracks);
    zag_definition definition = scenario_definition(&tracks);
    reject_bad_input(definition);
    reject_transition_cycle(definition);
    check_inherited_transition(definition);
    check_zero_time_interrupt(&definition);
    check_long_step_markers(definition);
    uint64_t digest = run_scenario(&definition);
    const uint64_t expected = UINT64_C(0x6849b698fb35fb2c);
    if (digest != expected) {
        fprintf(stderr, "Scenario digest %016" PRIx64 ", expected %016" PRIx64 "\n",
                digest, expected);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
