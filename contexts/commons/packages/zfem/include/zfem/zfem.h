// SPDX-License-Identifier: Apache-2.0
#ifndef ZFEM_H
#define ZFEM_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zfem_vec;
typedef struct { zfem_vec col[3]; } zfem_mat;
typedef struct { double young, poisson; } zfem_material;
typedef struct {
    size_t id[4];
    zfem_mat inverse, edges;
    double volume;
} zfem_tet;

typedef struct {
    zfem_mat F, P;
    double J, energy; // Relative volume and energy per rest volume
    zfem_vec force[4];
} zfem_response;

typedef struct {
    zfem_vec position, velocity;
    double mass;
} zfem_node;

typedef struct {
    double dt, damping, floor_z, friction;
    zfem_vec gravity;
    unsigned iterations;
    zfem_material material;
} zfem_options;

// Caller supplies one scratch record per node and one multiplier pair per tet.
typedef struct { zfem_vec start, predicted; } zfem_work;
typedef struct {
    double dev, hydro;
    bool repairing;
    unsigned repairs; // Recovery sweeps during the last step
    zfem_vec impulse[4];
} zfem_pair;

bool zfem_prepare(zfem_tet *out, const zfem_vec *rest, size_t count,
                  const size_t indices[4]);
// Current positions and returned forces are in local tetrahedron order.
bool zfem_evaluate(zfem_response *out, const zfem_tet *tet,
                   const zfem_vec current[4], zfem_material material);
// All arrays must be disjoint. Nodes are committed only on success.
bool zfem_step(zfem_node *nodes, size_t count, const zfem_tet *tets,
               size_t elements, zfem_options options, zfem_work *work,
               zfem_pair *pairs);
// Non-cryptographic regression fingerprint of ordered node state.
uint64_t zfem_digest(const zfem_node *nodes, size_t count);

#endif
