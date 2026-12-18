/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMGFLUID_H
#define ZMGFLUID_H

#include <stddef.h>
#include <stdint.h>

typedef enum { ZMG_DIRICHLET, ZMG_NEUMANN } zmg_boundary;
typedef struct {
    size_t n, dim;
    double dx;
    zmg_boundary boundary;
} zmg_grid;

typedef struct { double *data; size_t count; } zmg_buffer;
typedef enum { ZMG_OK, ZMG_INVALID, ZMG_INCOMPATIBLE, ZMG_RANGE, ZMG_LIMIT } zmg_status;
typedef struct {
    zmg_status status;
    unsigned cycles;
    double l2, linf;
    uint64_t digest;
} zmg_result;

/* Sizes are counts of doubles. Pressure occupies the first n^dim entries. */
size_t zmg_workspace(zmg_grid g);
size_t zmg_faces(zmg_grid g);
zmg_result zmg_solve(zmg_grid g, zmg_buffer work, zmg_buffer rhs,
                     unsigned cycles, double tolerance);
/* Dirichlet surface samples are excluded from the fluid and report zero.
   Neumann projection closes exterior faces and constrains every cell. */
zmg_status zmg_divergence(zmg_grid g, zmg_buffer velocity, zmg_buffer out);
zmg_result zmg_project(zmg_grid g, zmg_buffer work, zmg_buffer velocity,
                       unsigned cycles, double tolerance);
#endif
