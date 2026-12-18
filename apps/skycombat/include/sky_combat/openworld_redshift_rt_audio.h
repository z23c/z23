/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: real-time 48 kHz stereo procedural flight audio engine for Project Redshift. */
#ifndef SKY_COMBAT_OPENWORLD_REDSHIFT_RT_AUDIO_H
#define SKY_COMBAT_OPENWORLD_REDSHIFT_RT_AUDIO_H

#include "sky_combat/openworld_redshift.h"

#include <stdbool.h>
#include <stdint.h>

struct rs_rt_audio {
    void *impl;
};

struct rs_rt_audio_snap {
    float time_sec;
    float speed_mps;
    float throttle;      /* 0..1 */
    float altitude_m;
    float dive;          /* 0..1 */
    float boost;         /* 0..1 */
    float cockpit;       /* 0 = exterior chase, 1 = cockpit */
    float arch_wet;      /* 0..1 viaduct arch / valley masonry reflection */
    float valley_wet;    /* 0..1 low-altitude valley/water reflection */
    float rival_dist_m;
    float rival_pan;     /* -1..+1 */
    float rival_gain;    /* 0..1 */
    float train_dist_m;
    float train_pan;     /* -1..+1 */
    float train_gain;    /* 0..1 */
    bool active;
    bool muted;
};

bool rs_rt_audio_start(struct rs_rt_audio *a);
void rs_rt_audio_update(struct rs_rt_audio *a, const struct rs_rt_audio_snap *snap);
void rs_rt_audio_trigger_ring(struct rs_rt_audio *a, int combo, bool bullseye);
void rs_rt_audio_trigger_reload(struct rs_rt_audio *a, bool ok);
/* Replace the ring crossing chime with bounded custom 48 kHz stereo PCM
 * (copies samples under lock; pass NULL/0 to restore procedural chime). */
bool rs_rt_audio_set_ring_sfx(struct rs_rt_audio *a, const float *interleaved_lr,
                              int frames, int sample_rate);
/* Query total audio frames rendered (for combined stress health proof). */
uint64_t rs_rt_audio_frames_rendered(const struct rs_rt_audio *a);
void rs_rt_audio_stop(struct rs_rt_audio *a);

/* Headless DSP verification helper (no OS audio device required). */
void rs_rt_audio_render_test_pcm(const struct rs_rt_audio_snap *snap,
                                 bool trigger_ring, int combo, bool bullseye,
                                 float *interleaved_lr, int frames);

void rs_rt_audio_snap_from_session(struct rs_rt_audio_snap *out,
                                   const struct rs_session *s,
                                   struct rs_vec3 ear,
                                   struct rs_vec3 right,
                                   bool cockpit);

#endif /* SKY_COMBAT_OPENWORLD_REDSHIFT_RT_AUDIO_H */
