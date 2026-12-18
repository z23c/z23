/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRIGSKIN_H
#define ZRIGSKIN_H

#include <stddef.h>

typedef struct { double x, y, z; } zr_vec;
typedef struct { double w; zr_vec v; } zr_quat;
typedef struct { zr_quat rotation; zr_vec translation; } zr_bone;
typedef struct { zr_vec position, normal, tangent; } zr_vertex;
typedef struct { size_t bone[4]; double weight[4]; } zr_skin;
typedef struct { size_t vertex; zr_vec position, normal; } zr_delta;
typedef struct { size_t first, count; double weight; } zr_shape;
typedef enum { ZR_DQS, ZR_LBS } zr_method;
typedef enum { ZR_GAUSSIAN, ZR_CONE } zr_kernel;

typedef struct {
    const zr_vertex *vertices;
    const zr_skin *skin;
    size_t count;
    const zr_bone *bones;
    size_t bone_count;
    const zr_shape *shapes;
    size_t shape_count;
    const zr_delta *deltas;
    size_t delta_count;
} zr_mesh;

/* Rotation distance in radians. Width is the standard deviation or cone radius.
 * Returns -1 for invalid input. Multiply a shape weight by the result. */
double zr_pose(zr_quat joint, zr_quat target, double width, zr_kernel kernel);

/* Disjoint output in vertex units. Discard output on failure.
 * Shape weights clamp to [0,1]. Nonnegative skin weights and nonzero
 * rotations are normalized internally. The skin weight sum must be positive.
 * Apply sparse offsets in bind space before the rigid bone transforms. */
bool zr_deform(const zr_mesh *mesh, zr_method method, zr_vertex *out, size_t capacity);

#endif
