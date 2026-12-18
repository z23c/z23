/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCLOTHFEM_H
#define ZCLOTHFEM_H

#include <stddef.h>

typedef struct { double x, y, z; } zcf_vec;

typedef struct {
    zcf_vec x, v;
    double mass;
    zcf_vec S[3];
} zcf_node;

#define ZCF_IDENTITY {{1,0,0},{0,1,0},{0,0,1}}

typedef struct {
    size_t i[3];
    double uv[3][2];
    double k_u, k_v, k_uv;
} zcf_face;

typedef struct {
    size_t i[4];
    double rest_length, rest_area, rest_angle, stiffness;
} zcf_hinge;

typedef struct {
    zcf_vec force, dv, r, p, ap, z;
    double diagonal;
} zcf_work;

typedef struct {
    zcf_node *nodes;
    size_t n;
    const zcf_face *faces;
    size_t nf;
    const zcf_hinge *hinges;
    size_t nh;
    zcf_work *work;
} zcf_mesh;

typedef struct {
    double dt, drag;
    zcf_vec gravity, wind;
    size_t iterations;
} zcf_step;

/* Elastic forces are returned in work[].force. */
bool zclothfem_energy(const zcf_mesh *mesh, double *energy);
bool zclothfem_step(zcf_mesh *mesh, zcf_step step);
#endif
