/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEXPRESSION_H
#define ZEXPRESSION_H

#include "zblendshape/zblendshape.h"
#include "zdialogue/zdialogue.h"
#include "zfacial/zfacial.h"
#include "zpuppetmotion/zpuppetmotion.h"

#include <stddef.h>
#include <stdint.h>

enum zexp_status {
    ZEXP_OK = 0,
    ZEXP_ERR_NULL = 1,
    ZEXP_ERR_RANGE = 2,
    ZEXP_ERR_VALUE = 3,
    ZEXP_ERR_ORDER = 4
};

/* Caller-owned face. Allocate it, pass it to zexp_init, then only through
   zexp_step. Head origin is (0, 0, 0): +X right, +Y up, +Z forward.
   Action-unit weights stay in [0, 1]. Eye yaw is within 35 degrees, eye
   pitch within 25, head yaw within 65, and head pitch within 35. */
typedef struct zexp_actor {
    double time;
    double au[ZFAC_AU_COUNT];
    double au_v[ZFAC_AU_COUNT];
    double micro;
    double micro_age;
    double blink_at;
    double blink_age;
    double breath_phase;
    double breath;
    double nod;
    double nod_v;
    double brow;
    double brow_v;
    double gesture;
    double saccade_u;
    double gaze_x, gaze_y, gaze_z;
    uint64_t rng;
    zfac_gaze gaze;
    zb_eyes eyes;
    zb_eyes saccade_from;
    struct zpm_state puppet;
    uint16_t speaker_id;
    uint8_t blinking;
    uint8_t micro_slot;
    uint8_t pad0, pad1;
} zexp_actor;

typedef struct zexp_output {
    zfac_pose pose;
    zb_eyes eyes;
    double breath;
    double head_nod;
    double brow_emphasis;
    double gesture;
    double head_yaw;
    double head_pitch;
} zexp_output;

/* speaker_id selects which dialogue line drives this face. seed selects
   the blink gap sequence. A zero seed still blinks deterministically. */
int zexp_init(zexp_actor *actor, uint16_t speaker_id, uint64_t seed);

/* Advance one fixed step. dt must lie in [0.001, 0.05]. emotion is a
   named zfac_emotion. gaze must be finite and not the origin. cues may be
   NULL only when cue_count is 0; starts must be non-decreasing and each
   cue must rise then fall. graph and dialogue are both NULL when no line
   is active, or both set and positioned on a live node. On any error the
   actor and output are left untouched. */
int zexp_step(zexp_actor *actor, double dt, enum zfac_emotion emotion,
              zfac_vec gaze, const zb_cue *cues, size_t cue_count,
              const zdg_graph *graph, const zdg_state *dialogue,
              zexp_output *out);

/* FNV-1a-64 of one normalized output. NULL or a non-finite field yields 0. */
uint64_t zexp_digest(const zexp_output *out);

#endif
