// SPDX-License-Identifier: Apache-2.0
#ifndef ZMULTIGRID_H
#define ZMULTIGRID_H
#include <stddef.h>
#include <stdint.h>

typedef enum { ZMG_FIXED, ZMG_FLUX } zmg_boundary;
typedef enum { ZMG_V = 1, ZMG_W = 2 } zmg_cycle;
typedef struct {
    int n, dim;
    zmg_boundary boundary;
    zmg_cycle cycle;
} zmg_grid;

// Unit square/cube, cell centers, x fastest. All lengths count doubles.
// Distinct arrays. Pressure is an initial guess, residual is final RMS.
size_t zmg_scratch(zmg_grid g);
bool zmg_solve(zmg_grid g, double *pressure, const double *rhs, size_t cells,
               double *work, size_t capacity, int cycles, double *residual);

typedef struct {
    double x[2], v[2], c[2][2], mass;
} zmg_particle;

// Two staggered components with one ghost layer, stride n+3.
// Face (i,j) is at (j+1)*(n+3)+i+1 in either component.
typedef struct {
    double mass[2], v[2], old[2];
} zmg_face;

size_t zmg_faces(int n);
// P2G stores the initial velocity in old. G2P reads old only for flip > 0.
bool zmg_p2g(int n, zmg_face *f, size_t length, const zmg_particle *p, size_t count,
             bool affine);
bool zmg_g2p(int n, const zmg_face *f, size_t length, zmg_particle *p, size_t count,
             double flip, bool affine);
size_t zmg_step_scratch(int n);
// Positions must be in [1/n,1-1/n] on both axes. Returns peak absolute divergence.
bool zmg_step(int n, zmg_face *f, size_t length, zmg_particle *p, size_t count,
              double dt, double gravity, double flip, double *work, size_t capacity,
              double *divergence);
uint64_t zmg_digest(const zmg_particle *p, size_t count);
#endif
