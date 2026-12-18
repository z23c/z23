/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPRINGNET_H
#define ZSPRINGNET_H

#include <stddef.h>
#include <stdint.h>

enum { ZSN_NODES = 128, ZSN_EDGES = 512 };
typedef struct { double x, y, z; } zsn_vec;
typedef struct { double a[3][3]; } zsn_matrix;
typedef enum { ZSN_FREE, ZSN_PIN, ZSN_PLANE } zsn_mode;
typedef struct {
    zsn_vec x, v, normal;
    double mass;
    zsn_mode mode;
} zsn_node;
typedef struct {
    size_t i, j;
    double rest, stiffness, beta;
} zsn_edge;
typedef struct {
    size_t count, edges;
    double alpha;
    zsn_vec gravity;
    zsn_node node[ZSN_NODES];
    zsn_edge edge[ZSN_EDGES];
} zsn_net;

typedef struct {
    zsn_vec force;
    zsn_matrix dx, projected_dx, dv;
    double potential;
} zsn_response;

typedef struct {
    double energy, residual;
    uint64_t digest;
} zsn_report;

typedef struct {
    zsn_vec normal, force, diag, r, p, q, z, v, x;
    double inertia;
} zsn_row;
typedef struct {
    zsn_row row[ZSN_NODES];
    zsn_matrix block[ZSN_EDGES];
} zsn_work;

/* Separation is x_i - x_j. All derivatives refer to endpoint i. */
bool zsn_spring(zsn_vec separation, double rest, double stiffness, double beta,
                zsn_response *out);
bool zsn_step(zsn_net *net, zsn_work *work, double dt);
bool zsn_measure(const zsn_net *net, zsn_work *work, zsn_report *out);

#endif
