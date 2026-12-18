/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

struct zcamrig_config zcamrig_defaults(void)
{
    return (struct zcamrig_config){
        .probe_radius = 0.18f, .desired_arm = 4.0f, .shoulder_offset = 0.45f,
        .min_pitch = -ZCAMRIG_PITCH_LIMIT, .max_pitch = ZCAMRIG_PITCH_LIMIT,
        .base_fov = 1.15f, .chase_fov = 1.55f, .chase_full_speed = 35.0f,
        .look_ahead_seconds = 0.18f, .max_look_ahead = 2.0f,
        .angular_rate = 18.0f, .chase_rate = 10.0f, .blend_rate = 10.0f,
        .fov_rate = 6.0f, .recovery_rate = 8.0f, .recovery_speed = 3.0f
    };
}

static bool positive_fields(const struct zcamrig_config *c)
{
    const float values[] = {
        c->probe_radius, c->desired_arm, c->base_fov, c->chase_fov,
        c->chase_full_speed, c->angular_rate, c->chase_rate, c->blend_rate,
        c->fov_rate, c->recovery_rate, c->recovery_speed
    };
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i)
        if (!zcontract_si_finite_dt(values[i])) return false;
    return true;
}

static bool valid_config(const struct zcamrig_config *c)
{
    return positive_fields(c)
        && isfinite(c->shoulder_offset)
        && isfinite(c->min_pitch) && isfinite(c->max_pitch)
        && c->min_pitch >= -ZCAMRIG_PITCH_LIMIT
        && c->max_pitch <= ZCAMRIG_PITCH_LIMIT
        && c->min_pitch <= c->max_pitch
        && c->base_fov <= c->chase_fov && c->chase_fov < 3.141592653589793
        && isfinite(c->look_ahead_seconds) && c->look_ahead_seconds >= 0
        && isfinite(c->max_look_ahead) && c->max_look_ahead >= 0;
}

static bool valid_input(const struct zcamrig_input *in)
{
    return in->mode >= ZCAMRIG_FIRST_PERSON && in->mode <= ZCAMRIG_CINEMATIC_CUT
        && cam_finite(cam_widen(in->eye)) && cam_finite(cam_widen(in->velocity))
        && isfinite(in->yaw) && isfinite(in->pitch) && isfinite(in->head_bob);
}

enum zcontract_err zcamrig_step(struct zcamrig_state *state,
                               const struct zcamrig_config *config,
                               const struct zcamrig_input *input,
                               const struct zcol_aabb *boxes, size_t count,
                               double dt, struct zcamrig_pose *out)
{
    if (!state || !config || !input || !out || (count && !boxes))
        return ZCONTRACT_INVALID_ARG;
    if (!valid_config(config) || !valid_input(input) || !zcontract_si_finite_dt(dt))
        return ZCONTRACT_INVALID_ARG;

    bool cinematic = input->mode == ZCAMRIG_CINEMATIC_CUT;
    bool cut = input->cut || (cinematic && !state->cinematic);
    bool snap = !state->initialized || cut;
    struct zcamrig_state next = *state;
    struct zcamrig_pose pose = {.camera_cut = cut};
    cam_vec offset;
    cam_track(&next, config, input, dt, snap, &pose, &offset);
    enum zcontract_err status = cam_place(config, boxes, count, cam_widen(input->eye),
                                          offset, dt, snap, &next, &pose);
    if (status != ZCONTRACT_OK) return status;

    cam_view(&pose);
    next.initialized = true;
    next.cinematic = cinematic;
    *state = next;
    *out = pose;
    return ZCONTRACT_OK;
}
