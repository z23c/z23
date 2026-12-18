/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zexp_internal.h"

#include <math.h>
#include <string.h>

static enum zpm_emotion map_emotion(enum zfac_emotion emotion)
{
    if (emotion == ZFAC_JOY)
        return ZPM_EMOTION_HAPPY;
    if (emotion == ZFAC_SURPRISE)
        return ZPM_EMOTION_SURPRISED;
    if (emotion == ZFAC_FOCUS || emotion == ZFAC_DETERMINED)
        return ZPM_EMOTION_FOCUSED;
    return ZPM_EMOTION_NEUTRAL;
}

static void snap_puppet(struct zpm_state *state)
{
    float raw[96];
    size_t n = sizeof *state / sizeof(float);
    size_t i;
    static_assert(sizeof *state % sizeof(float) == 0, "puppet span");
    static_assert(sizeof *state / sizeof(float) <= 96, "puppet bound");
    memcpy(raw, state, sizeof *state);
    for (i = 0; i < n; ++i)
        raw[i] = (float)zexp_snap((double)raw[i]);
    memcpy(state, raw, sizeof *state);
}

static int drive_puppet(zexp_actor *actor, enum zfac_emotion emotion,
                        zfac_vec gaze, double dt, int speaking)
{
    struct zpm_input in = {0};
    struct zpm_pose pose;
    in.look_target[0] = (float)gaze.x;
    in.look_target[1] = (float)gaze.y;
    in.look_target[2] = (float)gaze.z;
    in.has_look_target = true;
    in.gesture = speaking ? ZPM_GESTURE_POINT : ZPM_GESTURE_NONE;
    in.emotion = map_emotion(emotion);
    in.emotion_weight = 1.0f;
    if (!zpm_step(&actor->puppet, &in, (float)dt, &pose))
        return ZEXP_ERR_VALUE;
    if (!isfinite((double)pose.chest_breath))
        return ZEXP_ERR_VALUE;
    snap_puppet(&actor->puppet);
    return ZEXP_OK;
}

static double gesture_weight(const struct zpm_state *state)
{
    double sum = 0.0;
    int i;
    for (i = 1; i < ZPM_GESTURE_COUNT; ++i)
        sum += (double)state->gesture_w[i];
    return zexp_clamp(sum, 0.0, 1.0);
}

static void spring_weight(double *value, double *velocity, double target, double k,
                          double dt)
{
    zexp_spring(value, velocity, target, k, dt);
    if (*value < 0.0) {
        *value = 0.0;
        *velocity = 0.0;
    }
    if (*value > 1.0) {
        *value = 1.0;
        *velocity = 0.0;
    }
}

int zexp_gesture_step(zexp_actor *actor, enum zfac_emotion emotion, zfac_vec gaze,
                      double dt, const zdg_node *line)
{
    int speaking = line && line->speaker_id == actor->speaker_id;
    double pulse;
    double nod_target;
    double brow_target;
    double gain;
    if (drive_puppet(actor, emotion, gaze, dt, speaking))
        return ZEXP_ERR_VALUE;
    actor->gesture = gesture_weight(&actor->puppet);
    pulse = sin(actor->time * 2.4 * 6.283185307179586);
    gain = 0.85;
    if (line && line->mood <= ZFAC_SPEAKING && line->mood == (uint16_t)emotion)
        gain = 1.0;
    nod_target = 0.0;
    if (speaking && pulse > 0.0)
        nod_target = pulse * gain;
    brow_target = 0.0;
    if (speaking)
        brow_target = 0.30 + 0.50 * (pulse > 0.0 ? pulse : 0.0);
    spring_weight(&actor->nod, &actor->nod_v, nod_target, 16.0, dt);
    spring_weight(&actor->brow, &actor->brow_v, brow_target, 12.0, dt);
    return ZEXP_OK;
}
