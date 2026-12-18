/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZANIMGRAPH_SCENARIO_H
#define ZANIMGRAPH_SCENARIO_H

#include "zanimgraph/zanimgraph.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum {
    ROOT, LEFT_LEG, LEFT_FOOT, RIGHT_LEG, RIGHT_FOOT, CHEST, ARM, HAND,
    BONES
};

enum { IDLE, LOCOMOTION, JUMP, LAND, STATES };
enum { REST, WALK, RUN, STRAFE, RISE, TOUCHDOWN, WAVE, BREATHE, CLIPS };
enum { SPEED, SIDE, TAKEOFF, WAVE_WEIGHT, BREATH_WEIGHT, PARAMS };
enum { FOOT_LEFT = 1, FOOT_RIGHT };
enum { TICKS = 180, HZ = 60 };
static const double scenario_dt = 1.0 / HZ;

#define POSE(x, y, z) {{x, y, z}, {0, 0, 0, 1}, {1, 1, 1}}
static const zanim_bone scenario_bones[BONES] = {
    [ROOT] = {-1, POSE(0, 0, 0)},
    [LEFT_LEG] = {ROOT, POSE(-0.25f, 0, 0)},
    [LEFT_FOOT] = {LEFT_LEG, POSE(0, -0.5f, 0)},
    [RIGHT_LEG] = {ROOT, POSE(0.25f, 0, 0)},
    [RIGHT_FOOT] = {RIGHT_LEG, POSE(0, -0.5f, 0)},
    [CHEST] = {ROOT, POSE(0, 0.5f, 0)},
    [ARM] = {CHEST, POSE(0.25f, 0.25f, 0)},
    [HAND] = {ARM, POSE(0.375f, 0, 0)},
};
#undef POSE

static const double scenario_duration[CLIPS] = {
    [REST] = 1.0, [WALK] = 1.0, [RUN] = 0.5, [STRAFE] = 1.5,
    [RISE] = 0.5, [TOUCHDOWN] = 0.25, [WAVE] = 1.0, [BREATHE] = 1.0,
};

typedef struct {
    zanim_key keys[CLIPS][BONES][3];
    zanim_channel channels[CLIPS][BONES];
    zag_clip clips[CLIPS];
} scenario_tracks;

static void scenario_move(zanim_key keys[BONES][3], unsigned clip)
{
    switch (clip) {
    case WALK:
    case RUN:
        keys[LEFT_LEG][1].pose.t.z += clip == WALK ? 0.25f : 0.5f;
        keys[RIGHT_LEG][1].pose.t.z -= clip == WALK ? 0.25f : 0.5f;
        keys[LEFT_FOOT][1].pose.t.y += 0.125f;
        break;
    case STRAFE:
        keys[LEFT_LEG][1].pose.t.x -= 0.375f;
        keys[RIGHT_LEG][1].pose.t.x += 0.375f;
        keys[RIGHT_FOOT][1].pose.t.y += 0.125f;
        break;
    case RISE:
        keys[ROOT][1].pose.t.y += 0.75f;
        break;
    case TOUCHDOWN:
        keys[ROOT][1].pose.t.y -= 0.125f;
        break;
    case WAVE:
        keys[ARM][1].pose.r = (zanim_quat){0, 0, 0.6f, 0.8f};
        keys[HAND][1].pose.r = (zanim_quat){0, 0, 0.8f, 0.6f};
        break;
    case BREATHE:
        keys[CHEST][1].pose.t.y += 0.125f;
        break;
    }
}

static void scenario_make_tracks(scenario_tracks *tracks)
{
    for (unsigned clip = 0; clip < CLIPS; ++clip) {
        double duration = scenario_duration[clip];
        for (unsigned bone = 0; bone < BONES; ++bone) {
            zanim_key *keys = tracks->keys[clip][bone];
            for (unsigned key = 0; key < 3; ++key)
                keys[key] = (zanim_key){(float)(duration * key / 2),
                                       scenario_bones[bone].bind};
            tracks->channels[clip][bone] = (zanim_channel){keys, 3};
        }
        scenario_move(tracks->keys[clip], clip);
        tracks->clips[clip] = (zag_clip){
            .channels = tracks->channels[clip], .duration = duration,
            .loop = clip != RISE && clip != TOUCHDOWN,
        };
    }
}

static const zag_marker scenario_feet[] = {
    {0.24, FOOT_LEFT}, {0.74, FOOT_RIGHT},
};

static const uint32_t scenario_samples[] = {WALK, RUN, STRAFE};
static const zp_point scenario_points[] = {{2.5, 0}, {5, 0}, {2.5, 2.5}};

static const zag_state scenario_states[STATES] = {
    [IDLE] = {.parent = ZAG_NONE, .clip = REST},
    [LOCOMOTION] = {
        .parent = ZAG_NONE, .clip = ZAG_NONE, .sync_group = 1,
        .samples = scenario_samples, .points = scenario_points, .sample_count = 3,
        .space = ZP_CARTESIAN, .x_param = SPEED, .y_param = SIDE,
        .markers = scenario_feet, .marker_count = 2,
    },
    [JUMP] = {.parent = ZAG_NONE, .clip = RISE},
    [LAND] = {.parent = ZAG_NONE, .clip = TOUCHDOWN},
};

static const zag_condition scenario_move_condition[] = {{SPEED, ZAG_GE, 2.5}};
static const zag_condition scenario_jump_condition[] = {{TAKEOFF, ZAG_SET, 0}};
static const zag_transition scenario_transitions[] = {
    {IDLE, LOCOMOTION, 1, 1.0, -1.0, true, scenario_move_condition, 1},
    {LOCOMOTION, JUMP, 2, 0.125, -1.0, true, scenario_jump_condition, 1},
    {JUMP, LAND, 1, 0.125, 1.0, true, NULL, 0},
    {LAND, IDLE, 1, 0.125, 1.0, true, NULL, 0},
};

static const zp_bone scenario_wave_mask[BONES] = {
    {SIZE_MAX, 0}, {ROOT, 0}, {LEFT_LEG, 0}, {ROOT, 0}, {RIGHT_LEG, 0},
    {ROOT, 0}, {SIZE_MAX, 1}, {ARM, 1},
};

static const zp_bone scenario_breath_mask[BONES] = {
    {SIZE_MAX, 0}, {ROOT, 0}, {LEFT_LEG, 0}, {ROOT, 0}, {RIGHT_LEG, 0},
    {SIZE_MAX, 1}, {SIZE_MAX, 0}, {ARM, 0},
};

static const zag_layer scenario_layers[] = {
    {WAVE, WAVE_WEIGHT, 1, scenario_wave_mask, false},
    {BREATHE, BREATH_WEIGHT, 0, scenario_breath_mask, true},
};

static const zag_param_type scenario_params[PARAMS] = {
    ZAG_FLOAT, ZAG_FLOAT, ZAG_TRIGGER, ZAG_FLOAT, ZAG_FLOAT,
};

static zag_definition scenario_definition(const scenario_tracks *tracks)
{
    return (zag_definition){
        .bones = scenario_bones, .bone_count = BONES,
        .clips = tracks->clips, .clip_count = CLIPS,
        .states = scenario_states, .state_count = STATES,
        .transitions = scenario_transitions, .transition_count = 4,
        .layers = scenario_layers, .layer_count = 2,
        .params = scenario_params, .param_count = PARAMS, .initial = IDLE,
    };
}

typedef struct {
    zanim_trs local[BONES], world[BONES];
    zsk_bone palette[BONES];
    zag_event events[8];
} scenario_frame;

static zag_output scenario_output(scenario_frame *frame)
{
    return (zag_output){
        .local = frame->local, .world = frame->world, .palette = frame->palette,
        .bone_capacity = BONES, .events = frame->events, .event_capacity = 8,
    };
}

static zp_point scenario_gait(unsigned tick)
{
    if (tick < 10) return (zp_point){0.25 * tick, 0};
    if (tick < 38) return (zp_point){2.5, 0};
    if (tick < 40) return (zp_point){2.5 + 2.5 * (tick - 37) / 3, 0};
    if (tick < 52) return (zp_point){5, 0};
    if (tick < 61) return (zp_point){2.5, 2.5};
    if (tick <= 65) return (zp_point){3.125, 1.25};
    return (zp_point){0, 0};
}

static bool scenario_drive(zag_runtime *runtime, unsigned tick, bool layered)
{
    zp_point gait = scenario_gait(tick);
    bool overlay = layered && tick >= 15 && tick < 40;
    double wave = overlay ? 1 : 0;
    double breath = overlay ? 0.5 : 0;
    return zag_set_float(runtime, SPEED, gait.x) == 0 &&
           zag_set_float(runtime, SIDE, gait.y) == 0 &&
           zag_set_float(runtime, WAVE_WEIGHT, wave) == 0 &&
           zag_set_float(runtime, BREATH_WEIGHT, breath) == 0 &&
           (tick != 65 || zag_set_trigger(runtime, TAKEOFF) == 0);
}

static uint64_t scenario_mix(uint64_t digest, uint64_t value)
{
    for (unsigned byte = 0; byte < 8; ++byte) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
    return digest;
}

static uint64_t scenario_quantize(uint64_t digest, double value)
{
    return scenario_mix(digest, (uint64_t)llround(value * 4096));
}

static uint64_t scenario_pose_digest(uint64_t digest, zanim_trs pose)
{
    const float values[] = {
        pose.t.x, pose.t.y, pose.t.z, pose.r.x, pose.r.y, pose.r.z, pose.r.w,
        pose.s.x, pose.s.y, pose.s.z,
    };
    for (size_t i = 0; i < sizeof(values) / sizeof(*values); ++i)
        digest = scenario_quantize(digest, values[i]);
    return digest;
}

static uint64_t scenario_digest(uint64_t digest, const zag_runtime *runtime,
                                const zag_output *out)
{
    digest = scenario_mix(digest, runtime->state);
    digest = scenario_quantize(digest, runtime->phase);
    for (unsigned bone = 0; bone < BONES; ++bone) {
        digest = scenario_pose_digest(digest, out->local[bone]);
        digest = scenario_pose_digest(digest, out->world[bone]);
        const zsk_bone *palette = &out->palette[bone];
        for (unsigned axis = 0; axis < 4; ++axis)
            digest = scenario_quantize(digest, palette->rotation[axis]);
        digest = scenario_quantize(digest, palette->translation.x);
        digest = scenario_quantize(digest, palette->translation.y);
        digest = scenario_quantize(digest, palette->translation.z);
    }
    digest = scenario_mix(digest, out->event_count);
    for (size_t event = 0; event < out->event_count; ++event) {
        digest = scenario_mix(digest, out->events[event].id);
        digest = scenario_mix(digest, out->events[event].track);
        digest = scenario_quantize(digest, out->events[event].time);
    }
    return digest;
}

#endif
