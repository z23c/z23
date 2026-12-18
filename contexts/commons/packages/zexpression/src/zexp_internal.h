/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEXP_INTERNAL_H
#define ZEXP_INTERNAL_H

#include "zexpression/zexpression.h"

double zexp_clamp(double x, double lo, double hi);
double zexp_snap(double x);
void zexp_spring(double *x, double *v, double goal, double k, double dt);
uint64_t zexp_rng(uint64_t *state);

int zexp_emotion_step(zexp_actor *actor, enum zfac_emotion emotion, double dt,
                      const zb_cue *cues, size_t cue_count);
int zexp_gaze_step(zexp_actor *actor, zfac_vec gaze, double dt);
int zexp_gesture_step(zexp_actor *actor, enum zfac_emotion emotion,
                      zfac_vec gaze, double dt, const zdg_node *line);

#endif
