/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFOOTIK_H
#define ZFOOTIK_H

#include <stddef.h>

typedef struct { double x, y, z; } zfootik_vec;
typedef struct { double w, x, y, z; } zfootik_quat;
typedef struct {
    zfootik_vec root, target, pole;
    double upper, lower, soft;
} zfootik_limb;

typedef enum {
    ZFOOTIK_OK, ZFOOTIK_LIMIT, ZFOOTIK_INVALID, ZFOOTIK_CAPACITY, ZFOOTIK_ALIAS
} zfootik_status;

typedef struct {
    zfootik_vec joint, end;
    zfootik_quat upper, lower;
    bool limited, fallback;
} zfootik_pose;

typedef struct {
    zfootik_vec point;
    zfootik_quat tilt;
    bool locked;
} zfootik_foot;

zfootik_status zfootik_solve(const zfootik_limb *limbs, size_t count,
                             zfootik_pose *poses, size_t capacity);
zfootik_status zfootik_drop(zfootik_limb left, zfootik_limb right,
                            double max_drop, double *drop);
zfootik_status zfootik_contact(zfootik_foot *foot, bool plant,
                               zfootik_vec point, zfootik_vec normal,
                               double pitch, double roll);

/* Zero-initialize anchor. A zero weight releases it. Output must be distinct. */
zfootik_status zfootik_blend(zfootik_foot *anchor, zfootik_foot *out,
                             zfootik_vec point, zfootik_vec normal,
                             double pitch, double roll, double weight,
                             double unlock_distance);

#endif
