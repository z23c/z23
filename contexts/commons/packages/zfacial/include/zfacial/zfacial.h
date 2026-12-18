// SPDX-License-Identifier: Apache-2.0
#ifndef ZFACIAL_H
#define ZFACIAL_H

#include <stddef.h>
#include <stdint.h>

enum zfac_au {
    ZFAC_INNER_RAISE, ZFAC_OUTER_RAISE, ZFAC_FURROW, ZFAC_LID_RAISE,
    ZFAC_BLINK_L, ZFAC_BLINK_R, ZFAC_SQUINT_L, ZFAC_SQUINT_R,
    ZFAC_CHEEK_RAISE_L, ZFAC_CHEEK_RAISE_R, ZFAC_NOSE_WRINKLE, ZFAC_UPPER_LIP,
    ZFAC_SMILE_L, ZFAC_SMILE_R, ZFAC_FROWN_L, ZFAC_FROWN_R,
    ZFAC_DIMPLE_L, ZFAC_DIMPLE_R, ZFAC_CHIN_RAISE, ZFAC_LOWER_LIP,
    ZFAC_LIP_STRETCH, ZFAC_FUNNEL, ZFAC_PUCKER, ZFAC_LIP_PRESS,
    ZFAC_LIP_TIGHTEN, ZFAC_LIPS_PART, ZFAC_JAW_OPEN, ZFAC_JAW_THRUST,
    ZFAC_JAW_LEFT, ZFAC_JAW_RIGHT, ZFAC_CHEEK_PUFF, ZFAC_CHEEK_SUCK,
    ZFAC_AU_COUNT
};
enum zfac_emotion {
    ZFAC_NEUTRAL, ZFAC_JOY, ZFAC_SURPRISE, ZFAC_FOCUS, ZFAC_DETERMINED, ZFAC_SPEAKING
};
typedef struct { double x, y, z; } zfac_vec;
typedef struct { zfac_vec position, normal; } zfac_vertex;
typedef struct { double w[ZFAC_AU_COUNT]; } zfac_pose;
typedef struct {
    size_t vertex;
    enum zfac_au first, second; // ZFAC_AU_COUNT as second means linear
    zfac_vertex delta;
} zfac_morph;

zfac_pose zfac_preset(enum zfac_emotion emotion);
bool zfac_apply(const zfac_pose *pose, const zfac_morph *morphs, size_t count,
                const zfac_vertex *base, zfac_vertex *out, size_t vertices);

enum zfac_viseme {
    ZFAC_SIL, ZFAC_AA, ZFAC_EE, ZFAC_OO, ZFAC_MBP, ZFAC_FV, ZFAC_SS, ZFAC_TH,
    ZFAC_VISEME_COUNT
};
typedef struct {
    double w[ZFAC_VISEME_COUNT], velocity[ZFAC_VISEME_COUNT];
    double low, mid, high, rms;
} zfac_speech;

// Zero-initialize both solvers before first use.
bool zfac_sync(zfac_speech *speech, const float *pcm, size_t samples, unsigned rate);

typedef struct {
    double eye_yaw, eye_pitch, head_yaw, head_pitch, blink;
    double yaw_speed, pitch_speed, fixation_yaw, fixation_pitch, time;
} zfac_gaze;

// World axes +X right, +Y up, +Z forward. Seconds in, degrees out.
bool zfac_track(zfac_gaze *gaze, zfac_vec origin, zfac_vec target, double seconds);

// Non-cryptographic replay checksum over exactly size bytes.
uint64_t zfac_digest(const void *data, size_t size);
#endif
