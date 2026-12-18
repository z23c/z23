/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZANIMPACK_H
#define ZANIMPACK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Quantized skeletal clip codec.
 * Rotation keys are 48-bit smallest-three unit quaternions:
 *   bits [1:0]   index of the largest component
 *   bits [16:2]  [31:17] [46:32]  the other three, 15-bit two's complement
 *   bit  47      reserved, must be zero
 * Kept components lie in [-1/sqrt(2), +1/sqrt(2)]. The dropped component
 * is flipped non-negative and rebuilt with a square root.
 * Translation and scale keys are 16-bit values inside a double-precision
 * axis-aligned box. A track whose component variance is below const_eps
 * is stored as one key. Evaluation reads packed keys in place.
 * Encode and decode use caller storage only. Overlapping buffers are rejected.
 */

enum {
    ZANIMPACK_OK = 0,
    ZANIMPACK_ERR_NULL = 1,
    ZANIMPACK_ERR_RANGE = 2,
    ZANIMPACK_ERR_TRUNC = 3,
    ZANIMPACK_ERR_CORRUPT = 4,
    ZANIMPACK_ERR_ALIAS = 5,
    ZANIMPACK_ERR_SMALL = 6,
    ZANIMPACK_CH_ROT = 0,
    ZANIMPACK_CH_POS = 1,
    ZANIMPACK_CH_SCALE = 2,
    ZANIMPACK_MAX_TRACKS = 64,
    ZANIMPACK_MAX_KEYS = 256,
    ZANIMPACK_QUAT_BYTES = 6
};

typedef struct zanimpack_quat {
    double x, y, z, w;
} zanimpack_quat;

typedef struct zanimpack_vec3 {
    double x, y, z;
} zanimpack_vec3;

typedef struct zanimpack_sample {
    int64_t time_us;
    zanimpack_vec3 v;
    zanimpack_quat q;
} zanimpack_sample;

typedef struct zanimpack_track_in {
    uint16_t bone;
    uint8_t channel;
    uint16_t key_count;
    double const_eps;
    const zanimpack_sample *keys;
} zanimpack_track_in;

typedef struct zanimpack_clip_in {
    uint16_t track_count;
    int64_t duration_us;
    const zanimpack_track_in *tracks;
} zanimpack_clip_in;

typedef struct zanimpack_track_view {
    uint16_t bone;
    uint16_t key_count;
    uint8_t channel;
    uint8_t flags;
    double min_x, min_y, min_z;
    double max_x, max_y, max_z;
    const uint8_t *keys;
    size_t keys_n;
} zanimpack_track_view;

typedef struct zanimpack_clip_view {
    uint16_t track_count;
    int64_t duration_us;
    zanimpack_track_view tracks[ZANIMPACK_MAX_TRACKS];
} zanimpack_clip_view;

int zanimpack_quat_pack(const zanimpack_quat *q, uint8_t out[6]);
int zanimpack_quat_unpack(const uint8_t in[6], zanimpack_quat *q);
int zanimpack_quat_angle_deg(const zanimpack_quat *a, const zanimpack_quat *b,
                            double *deg);

size_t zanimpack_bound(uint16_t track_count, uint16_t keys_per_track);

int zanimpack_encode(const zanimpack_clip_in *clip, uint8_t *out, size_t cap,
                     size_t *out_n);
int zanimpack_decode(const uint8_t *bytes, size_t n, zanimpack_clip_view *view);
int zanimpack_eval(const zanimpack_clip_view *view, uint16_t track,
                   int64_t time_us, zanimpack_sample *out);

#ifdef __cplusplus
}
#endif

#endif
