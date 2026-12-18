/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZREMESH_H
#define ZREMESH_H
#include <stdint.h>

enum { ZR_VERTICES = 256, ZR_FACES = 512, ZR_EDGES = 3 * ZR_FACES };
typedef struct {
    double x, y, z;
} zr_point;
typedef struct {
    unsigned v[3];
} zr_face;
typedef struct {
    unsigned a, b;
} zr_pair;
typedef struct {
    unsigned vertices, faces, sharp;
    zr_point p[ZR_VERTICES];
    zr_face f[ZR_FACES];
    zr_pair feature[ZR_EDGES];
} zr_mesh;

typedef struct {
    int euler;
    unsigned edges, boundary, splits, collapses, flips, moves;
    double shortest, longest, min_angle_rad;
    uint64_t digest;
} zr_quality;

typedef enum { ZR_OK, ZR_INVALID, ZR_CAPACITY } zr_status;

/* Zero rounds measures the input. All three objects must be disjoint.
   Failure leaves outputs untouched. */
zr_status zremesh(const zr_mesh *input, zr_mesh *output, zr_quality *quality, double target,
                  unsigned rounds, double lambda);
#endif
