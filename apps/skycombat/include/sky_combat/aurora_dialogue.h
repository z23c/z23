/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef AURORA_DIALOGUE_H
#define AURORA_DIALOGUE_H
#include "aurora_nav.h"
#include "aurora_snapshot.h"

enum aurora_guide_id { AURORA_PIP, AURORA_ASTRA, AURORA_SOL, AURORA_TERRA, AURORA_GUIDES };
typedef struct {
    const char *id, *node, *head;
    aurora_vec3 anchor, focus, approach;
    double yaw, radius;
    const char *intro, *questions[3];
} aurora_guide;
extern const aurora_guide aurora_guides[AURORA_GUIDES];

typedef struct { double hover, head_yaw, head_pitch; } aurora_pose;
/* Head offsets relative to the resting guide, positive pitch looks up. */
aurora_pose aurora_guide_pose(int id, aurora_vec3 eye, double seconds);
int aurora_guide_nearest(double px, double pz, double yaw, double max_dist);
/* Zero-based choices, -1 for introduction. False on truncation or bad input. */
bool aurora_dialogue_answer(int id, int question, const aurora_snapshot *snap,
                            int64_t now_sec, char *out, size_t cap);
#endif
