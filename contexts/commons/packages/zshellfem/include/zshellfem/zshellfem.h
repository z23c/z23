/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSHELLFEM_H
#define ZSHELLFEM_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zsf_vec;
typedef struct { zsf_vec reference, position; } zsf_node;
typedef struct { size_t i[3]; } zsf_face;

/* Oriented faces (0,1,2) and (1,0,3). Angles in radians. */
typedef struct {
    size_t i[4];
    double rest_angle, dissipated;
} zsf_hinge;

typedef struct {
    const zsf_node *nodes;
    size_t count;
    const zsf_face *faces;
    size_t face_count;
    zsf_hinge *hinges;
    size_t hinge_count;
    double thickness, young, poisson, yield_angle;
} zsf_shell;

typedef struct {
    double membrane, bending, elastic, dissipated, total;
    uint64_t digest;
} zsf_result;

/* Buffers must be disjoint. On failure forces are unspecified.
   Only a successful call with commit=true advances hinge history. */
bool zshellfem_eval(const zsf_shell *shell, bool commit, zsf_vec *forces,
                    size_t capacity, zsf_result *result);
#endif
