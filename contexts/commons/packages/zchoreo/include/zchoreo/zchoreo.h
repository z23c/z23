/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCHOREO_H
#define ZCHOREO_H

#include <stddef.h>
#include <stdint.h>

/* Fixed-point only: angles are milliradians (mrad), lengths millimetres (mm),
 * times milliseconds (ms), scales and alphas are thousandths (milli). */

#define ZCH_BPM_MIN 60u
#define ZCH_BPM_MAX 200u
#define ZCH_MAX_CUES 16u
#define ZCH_MAX_TEXT 256u
#define ZCH_MAX_CHARS_PER_SEC 200u
#define ZCH_MAX_HOLD_MS 60000u
#define ZCH_MAX_TIME_MS 3600000u
#define ZCH_EMOTION_COUNT 8u

typedef enum zch_status {
    ZCH_OK = 0,
    ZCH_ERR_NULL,
    ZCH_ERR_CLIP,
    ZCH_ERR_BPM,
    ZCH_ERR_STYLE,
    ZCH_ERR_TEXT,
    ZCH_ERR_RANGE,
    ZCH_ERR_STATE,
    ZCH_ERR_FULL,
    ZCH_ERR_ORDER,
    ZCH_ERR_SHOT,
    ZCH_ERR_EMOTION
} zch_status;

typedef enum zch_clip {
    ZCH_CLIP_IDLE_BREATHE,
    ZCH_CLIP_DANCE_GROOVE,
    ZCH_CLIP_DANCE_WAVE,
    ZCH_CLIP_DANCE_SPIN,
    ZCH_CLIP_DANCE_VICTORY,
    ZCH_CLIP_KATA_GUARD,
    ZCH_CLIP_KATA_KICK,
    ZCH_CLIP_KATA_SLASH,
    ZCH_CLIP_BOW_GREET,
    ZCH_CLIP_COUNT
} zch_clip;

typedef enum zch_bubble_style {
    ZCH_BUBBLE_SPEECH,
    ZCH_BUBBLE_THOUGHT,
    ZCH_BUBBLE_SHOUT,
    ZCH_BUBBLE_STYLE_COUNT
} zch_bubble_style;

typedef enum zch_bubble_phase {
    ZCH_BUBBLE_HIDDEN,
    ZCH_BUBBLE_ACTIVE,
    ZCH_BUBBLE_FADING,
    ZCH_BUBBLE_DONE
} zch_bubble_phase;

typedef enum zch_shot {
    ZCH_SHOT_WIDE,
    ZCH_SHOT_OVER_SHOULDER,
    ZCH_SHOT_CLOSEUP_FACE,
    ZCH_SHOT_LOW_ACTION,
    ZCH_SHOT_COUNT
} zch_shot;

typedef struct zch_pose {
    int32_t pelvis_bob_mm;
    int32_t torso_twist_mrad;
    int32_t head_nod_mrad;
    int32_t l_arm_pitch_mrad;
    int32_t l_arm_roll_mrad;
    int32_t l_elbow_mrad;
    int32_t r_arm_pitch_mrad;
    int32_t r_arm_roll_mrad;
    int32_t r_elbow_mrad;
    int32_t l_leg_hip_mrad;
    int32_t l_leg_knee_mrad;
    int32_t r_leg_hip_mrad;
    int32_t r_leg_knee_mrad;
} zch_pose;

/* The text is borrowed: the caller keeps it alive while the bubble is used. */
typedef struct zch_bubble {
    const char *text;
    size_t text_len;
    uint32_t chars_per_sec;
    uint32_t hold_ms;
    zch_bubble_style style;
    uint32_t elapsed_ms;
    size_t visible_chars;
    uint32_t scale_milli;
    uint32_t alpha_milli;
    zch_bubble_phase phase;
} zch_bubble;

typedef struct zch_cue {
    uint32_t start_ms;
    uint32_t duration_ms;
    zch_clip clip;
    uint32_t bpm;
    zch_shot camera;
    uint32_t emotion_id;
    const char *text; /* borrowed; may be NULL when text_len is 0 */
    size_t text_len;
    zch_bubble_style style;
    uint32_t chars_per_sec;
    uint32_t hold_ms;
} zch_cue;

typedef struct zch_movie {
    zch_cue cues[ZCH_MAX_CUES];
    uint32_t count;
    uint32_t end_ms;
} zch_movie;

typedef struct zch_frame {
    uint32_t cue_index;
    zch_clip clip;
    zch_shot camera;
    uint32_t emotion_id;
    zch_pose pose;
    zch_bubble bubble;
} zch_frame;

/* Failed pose, show and sample calls clear any supplied output.
 * Failed step and add calls preserve the existing bubble or movie.
 * Cue intervals include the start and exclude the end. Gaps are allowed. */
zch_status zch_eval_pose(zch_clip clip, uint32_t time_ms, uint32_t bpm, zch_pose *out);

zch_status zch_bubble_init(zch_bubble *b);
zch_status zch_bubble_show(zch_bubble *b, zch_bubble_style style, const char *text,
                           size_t text_len, uint32_t chars_per_sec, uint32_t hold_ms);
zch_status zch_bubble_step(zch_bubble *b, uint32_t dt_ms);

zch_status zch_movie_init(zch_movie *m);
zch_status zch_movie_add_cue(zch_movie *m, const zch_cue *cue);
zch_status zch_movie_sample(const zch_movie *m, uint32_t time_ms, zch_frame *out);

#endif
