/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPOSEBLEND_H
#define ZPOSEBLEND_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y; } zp_point;
typedef enum { ZP_CARTESIAN, ZP_POLAR } zp_space;
typedef struct { double x, y, z, w; } zp_quat;
typedef struct { double x, y, z; zp_quat rotation; } zp_joint;
typedef enum { ZP_NLERP, ZP_SLERP, ZP_EXTRACT, ZP_APPLY } zp_mode;
typedef struct { size_t parent; double weight; } zp_bone;
typedef struct { double x, v, a; } zp_motion;

bool zp_weights(const zp_point *samples, size_t count, zp_point query,
                zp_space space, double *out, size_t capacity);
bool zp_mask(const zp_bone *bones, size_t count, double *out, size_t capacity);
bool zp_pose(const zp_joint *base, const zp_joint *layer, size_t count,
             zp_mode mode, double weight, const double *mask,
             zp_joint *out, size_t capacity);
bool zp_quintic(zp_motion start, double duration, double time, zp_motion *out);
bool zp_damper(double offset, double velocity, double rate, double time, zp_motion *out);

#endif
