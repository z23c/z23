/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zexp_internal.h"

#include <math.h>
#include <string.h>

double zexp_clamp(double x, double lo, double hi)
{
    if (x < lo)
        return lo;
    if (x > hi)
        return hi;
    return x;
}

double zexp_snap(double x)
{
    double scaled;
    double adj;
    if (!isfinite(x))
        return x;
    scaled = x * 1000000.0;
    adj = scaled < 0.0 ? -0.5 : 0.5;
    return (double)(long long)(scaled + adj) / 1000000.0;
}

void zexp_spring(double *x, double *v, double goal, double k, double dt)
{
    double offset = *x - goal;
    double step = (*v + k * offset) * dt;
    double decay = exp(-k * dt);
    *x = goal + (offset + step) * decay;
    *v = (*v - k * step) * decay;
}

uint64_t zexp_rng(uint64_t *state)
{
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    if (x == 0)
        x = UINT64_C(0xA5A5A5A5A5A5A5A5);
    *state = x;
    return x;
}

int zexp_init(zexp_actor *actor, uint16_t speaker_id, uint64_t seed)
{
    if (!actor)
        return ZEXP_ERR_NULL;
    memset(actor, 0, sizeof *actor);
    actor->speaker_id = speaker_id;
    actor->rng = seed ? seed : UINT64_C(0x9E3779B97F4A7C15);
    actor->blink_at = 0.55;
    actor->blink_age = -1.0;
    actor->saccade_u = 1.0;
    actor->gaze_z = 1.0;
    actor->breath = 0.5;
    if (!zpm_init(&actor->puppet))
        return ZEXP_ERR_VALUE;
    return ZEXP_OK;
}

static int timing_ok(double dt, zfac_vec gaze, enum zfac_emotion emotion)
{
    if (!(dt >= 0.001 && dt <= 0.05))
        return ZEXP_ERR_VALUE;
    if (!isfinite(gaze.x) || !isfinite(gaze.y) || !isfinite(gaze.z))
        return ZEXP_ERR_VALUE;
    if (gaze.x == 0.0 && gaze.y == 0.0 && gaze.z == 0.0)
        return ZEXP_ERR_VALUE;
    if ((unsigned)emotion > ZFAC_SPEAKING)
        return ZEXP_ERR_RANGE;
    return ZEXP_OK;
}

static int cue_one(const zb_cue *cue)
{
    if (!isfinite(cue->start) || !isfinite(cue->peak) || !isfinite(cue->end))
        return ZEXP_ERR_VALUE;
    if (!isfinite(cue->strength) || cue->strength < 0.0 || cue->strength > 1.0)
        return ZEXP_ERR_VALUE;
    if (!(cue->start < cue->peak && cue->peak < cue->end))
        return ZEXP_ERR_ORDER;
    if (cue->channel >= ZFAC_VISEME_COUNT)
        return ZEXP_ERR_RANGE;
    return ZEXP_OK;
}

static int cue_span(const zb_cue *cues, size_t count)
{
    size_t i;
    if (count > 64)
        return ZEXP_ERR_RANGE;
    if (count && !cues)
        return ZEXP_ERR_NULL;
    for (i = 0; i < count; ++i) {
        int rc = cue_one(&cues[i]);
        if (rc)
            return rc;
        if (i && cues[i].start < cues[i - 1].start)
            return ZEXP_ERR_ORDER;
    }
    return ZEXP_OK;
}

static int turn_ok(const zdg_graph *graph, const zdg_state *dialogue)
{
    if (!graph && !dialogue)
        return ZEXP_OK;
    if (!graph || !dialogue)
        return ZEXP_ERR_NULL;
    if (!zdg_at(graph, dialogue))
        return ZEXP_ERR_RANGE;
    return ZEXP_OK;
}

static int emit_pose(zexp_actor *actor, zexp_output *out)
{
    int i;
    for (i = 0; i < ZFAC_AU_COUNT; ++i) {
        if (!isfinite(actor->au[i]) || !isfinite(actor->au_v[i]))
            return ZEXP_ERR_VALUE;
        actor->au_v[i] = zexp_snap(actor->au_v[i]);
        actor->au[i] = zexp_snap(zexp_clamp(actor->au[i], 0.0, 1.0));
        out->pose.w[i] = actor->au[i];
    }
    return ZEXP_OK;
}

static int emit_eyes(zexp_actor *actor, zexp_output *out)
{
    zb_eye *eye[2];
    int i;
    eye[0] = &actor->eyes.left;
    eye[1] = &actor->eyes.right;
    for (i = 0; i < 2; ++i) {
        if (!isfinite(eye[i]->yaw) || !isfinite(eye[i]->pitch))
            return ZEXP_ERR_VALUE;
        if (!isfinite(eye[i]->closure))
            return ZEXP_ERR_VALUE;
        eye[i]->yaw = zexp_snap(zexp_clamp(eye[i]->yaw, -35.0, 35.0));
        eye[i]->pitch = zexp_snap(zexp_clamp(eye[i]->pitch, -25.0, 25.0));
        eye[i]->closure = zexp_snap(zexp_clamp(eye[i]->closure, 0.0, 1.0));
    }
    out->eyes = actor->eyes;
    return ZEXP_OK;
}

static int emit_body(zexp_actor *actor, zexp_output *out)
{
    if (!isfinite(actor->breath) || !isfinite(actor->nod) || !isfinite(actor->brow))
        return ZEXP_ERR_VALUE;
    if (!isfinite(actor->gesture) || !isfinite(actor->gaze.head_yaw))
        return ZEXP_ERR_VALUE;
    if (!isfinite(actor->gaze.head_pitch))
        return ZEXP_ERR_VALUE;
    actor->breath = zexp_snap(zexp_clamp(actor->breath, 0.0, 1.0));
    actor->nod = zexp_snap(zexp_clamp(actor->nod, 0.0, 1.0));
    actor->brow = zexp_snap(zexp_clamp(actor->brow, 0.0, 1.0));
    actor->gesture = zexp_snap(zexp_clamp(actor->gesture, 0.0, 1.0));
    actor->gaze.head_yaw = zexp_snap(zexp_clamp(actor->gaze.head_yaw, -65.0, 65.0));
    actor->gaze.head_pitch = zexp_snap(zexp_clamp(actor->gaze.head_pitch, -35.0, 35.0));
    out->breath = actor->breath;
    out->head_nod = actor->nod;
    out->brow_emphasis = actor->brow;
    out->gesture = actor->gesture;
    out->head_yaw = actor->gaze.head_yaw;
    out->head_pitch = actor->gaze.head_pitch;
    return ZEXP_OK;
}

static void snap_clock(zexp_actor *actor)
{
    actor->time = zexp_snap(actor->time);
    actor->micro = zexp_snap(actor->micro);
    actor->micro_age = zexp_snap(actor->micro_age);
    actor->blink_at = zexp_snap(actor->blink_at);
    actor->blink_age = zexp_snap(actor->blink_age);
    actor->breath_phase = zexp_snap(actor->breath_phase);
    actor->nod_v = zexp_snap(actor->nod_v);
    actor->brow_v = zexp_snap(actor->brow_v);
    actor->saccade_u = zexp_snap(zexp_clamp(actor->saccade_u, 0.0, 1.0));
    actor->gaze_x = zexp_snap(actor->gaze_x);
    actor->gaze_y = zexp_snap(actor->gaze_y);
    actor->gaze_z = zexp_snap(actor->gaze_z);
    actor->gaze.eye_yaw = zexp_snap(actor->gaze.eye_yaw);
    actor->gaze.eye_pitch = zexp_snap(actor->gaze.eye_pitch);
    actor->gaze.blink = zexp_snap(actor->gaze.blink);
    actor->gaze.yaw_speed = zexp_snap(actor->gaze.yaw_speed);
    actor->gaze.pitch_speed = zexp_snap(actor->gaze.pitch_speed);
    actor->gaze.fixation_yaw = zexp_snap(actor->gaze.fixation_yaw);
    actor->gaze.fixation_pitch = zexp_snap(actor->gaze.fixation_pitch);
    actor->gaze.time = zexp_snap(actor->gaze.time);
    actor->saccade_from.left.yaw = zexp_snap(actor->saccade_from.left.yaw);
    actor->saccade_from.left.pitch = zexp_snap(actor->saccade_from.left.pitch);
    actor->saccade_from.left.closure = zexp_snap(actor->saccade_from.left.closure);
    actor->saccade_from.right.yaw = zexp_snap(actor->saccade_from.right.yaw);
    actor->saccade_from.right.pitch = zexp_snap(actor->saccade_from.right.pitch);
    actor->saccade_from.right.closure = zexp_snap(actor->saccade_from.right.closure);
}

int zexp_step(zexp_actor *actor, double dt, enum zfac_emotion emotion,
              zfac_vec gaze, const zb_cue *cues, size_t cue_count,
              const zdg_graph *graph, const zdg_state *dialogue,
              zexp_output *out)
{
    zexp_actor next;
    zexp_output local;
    const zdg_node *line;
    int rc;
    if (!actor || !out)
        return ZEXP_ERR_NULL;
    rc = timing_ok(dt, gaze, emotion);
    if (rc)
        return rc;
    rc = cue_span(cues, cue_count);
    if (rc)
        return rc;
    rc = turn_ok(graph, dialogue);
    if (rc)
        return rc;
    next = *actor;
    next.time += dt;
    line = graph ? zdg_at(graph, dialogue) : NULL;
    rc = zexp_emotion_step(&next, emotion, dt, cues, cue_count);
    if (rc)
        return rc;
    rc = zexp_gaze_step(&next, gaze, dt);
    if (rc)
        return rc;
    rc = zexp_gesture_step(&next, emotion, gaze, dt, line);
    if (rc)
        return rc;
    rc = emit_pose(&next, &local);
    if (rc)
        return rc;
    rc = emit_eyes(&next, &local);
    if (rc)
        return rc;
    rc = emit_body(&next, &local);
    if (rc)
        return rc;
    snap_clock(&next);
    *actor = next;
    *out = local;
    return ZEXP_OK;
}

static int32_t milli(double x)
{
    double scaled = x * 1000000.0;
    double adj = scaled < 0.0 ? -0.5 : 0.5;
    return (int32_t)(scaled + adj);
}

uint64_t zexp_digest(const zexp_output *out)
{
    int32_t words[ZFAC_AU_COUNT + 12];
    double extra[12];
    int i;
    int n = 0;
    if (!out)
        return 0;
    for (i = 0; i < ZFAC_AU_COUNT; ++i) {
        if (!isfinite(out->pose.w[i]))
            return 0;
        words[n++] = milli(out->pose.w[i]);
    }
    extra[0] = out->eyes.left.yaw;
    extra[1] = out->eyes.left.pitch;
    extra[2] = out->eyes.left.closure;
    extra[3] = out->eyes.right.yaw;
    extra[4] = out->eyes.right.pitch;
    extra[5] = out->eyes.right.closure;
    extra[6] = out->breath;
    extra[7] = out->head_nod;
    extra[8] = out->brow_emphasis;
    extra[9] = out->gesture;
    extra[10] = out->head_yaw;
    extra[11] = out->head_pitch;
    for (i = 0; i < 12; ++i) {
        if (!isfinite(extra[i]))
            return 0;
        words[n++] = milli(extra[i]);
    }
    return zfac_digest(words, (size_t)n * sizeof words[0]);
}
