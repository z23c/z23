/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDUALQUAT_H
#define ZDUALQUAT_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zdq_vec;
typedef struct { double w, x, y, z; } zdq_quat;
typedef struct { zdq_quat real, dual; } zdq_pose;
typedef struct { double m[4][4]; } zdq_matrix;
typedef struct { zdq_vec point, normal; } zdq_vertex;

bool zdq_normalize(zdq_pose q, zdq_pose *out);
bool zdq_make(zdq_quat rotation, zdq_vec translation, zdq_pose *out);
bool zdq_inverse(zdq_pose q, zdq_pose *out);
bool zdq_mul(zdq_pose a, zdq_pose b, zdq_pose *out);
bool zdq_point(zdq_pose q, zdq_vec p, zdq_vec *out);
bool zdq_direction(zdq_pose q, zdq_vec normal_or_tangent, zdq_vec *out);
bool zdq_to_matrix(zdq_pose q, zdq_matrix *out);
bool zdq_from_matrix(zdq_matrix matrix, zdq_pose *out);
bool zdq_sclerp(zdq_pose a, zdq_pose b, double t, zdq_pose *out);
bool zdq_blend(const zdq_pose *bones, const double *weights, size_t count, zdq_pose *out);
bool zdq_skin(const zdq_pose *bones, size_t bone_count, const double *weights,
              size_t weight_count, const zdq_vertex *input, size_t count,
              zdq_vertex *output, size_t capacity);
bool zdq_digest(const zdq_vertex *vertices, size_t count, uint64_t *out);

#endif
