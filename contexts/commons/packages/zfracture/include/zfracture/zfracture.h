// SPDX-License-Identifier: Apache-2.0
#ifndef ZFRACTURE_H
#define ZFRACTURE_H
#include <stddef.h>
#include <stdint.h>

enum {
    ZFR_CELLS = 32,
    ZFR_FACES = ZFR_CELLS + 5,
    ZFR_POINTS = 2 * ZFR_FACES,
    ZFR_BONDS = ZFR_CELLS * (ZFR_CELLS - 1) / 2,
    ZFR_ANCHORED = 1
};
typedef struct {
    double x[3];
} zfr_vec;
typedef struct {
    unsigned count, vertex[ZFR_POINTS];
} zfr_face;
typedef struct {
    unsigned points, faces;
    zfr_vec point[ZFR_POINTS];
    zfr_face face[ZFR_FACES];
    double volume, mass;
    zfr_vec centroid;
    double inertia[3][3];
} zfr_cell;
typedef struct {
    unsigned count;
    zfr_cell cell[ZFR_CELLS];
} zfr_mesh;
typedef struct {
    unsigned a, b;
    double strength_n;
    bool broken;
} zfr_bond;
typedef struct {
    unsigned count, bonds;
    unsigned flags[ZFR_CELLS], island[ZFR_CELLS];
    bool detached[ZFR_CELLS];
    zfr_vec velocity[ZFR_CELLS];
    zfr_bond bond[ZFR_BONDS];
} zfr_graph;

// Sites must be distinct and inside the closed box. All buffers are disjoint.
// Discard the output on failure.
bool zfr_partition(const double min[3], const double max[3], const zfr_vec *sites, size_t count,
                   double density, zfr_mesh *out);
// Zero initialize graph, then set count, flags, bonds and bond entries.
bool zfr_impact(const zfr_mesh *mesh, zfr_graph *graph, unsigned hit, const double impulse[3],
                double seconds);
// Non-cryptographic reproducibility checksum of a successful partition.
uint64_t zfr_digest(const zfr_mesh *mesh);
#endif
