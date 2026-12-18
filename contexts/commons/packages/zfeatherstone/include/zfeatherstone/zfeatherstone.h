/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFEATHERSTONE_H
#define ZFEATHERSTONE_H
#include <stddef.h>

enum { ZF_MAX = 32 };
typedef struct { double x[3]; } zf_vec;
typedef struct { double x[6]; } zf_spatial;
typedef struct { double a[6][6]; } zf_matrix;
typedef struct { double x[ZF_MAX]; } zf_joints;
typedef struct { zf_joints q, qd; } zf_state;
typedef struct { double h[ZF_MAX][ZF_MAX]; } zf_mass;

enum zf_kind { ZF_FIXED, ZF_REVOLUTE, ZF_PRISMATIC };
typedef struct {
    int parent;
    enum zf_kind kind;
    zf_vec offset, axis, com, moments;
    double mass;
    double target, kp, kd, lower, upper, stiffness, damping;
} zf_body;

typedef struct {
    size_t count;
    zf_vec gravity;
    zf_body body[ZF_MAX];
} zf_model;

typedef struct {
    zf_matrix up, world, inertia;
    zf_spatial s, v, c, bias, a, column;
    double pivot, residual;
    int joint;
} zf_link;
typedef struct { zf_link link[ZF_MAX]; } zf_work;

zf_spatial zf_motion_cross(zf_spatial v, zf_spatial w);
zf_spatial zf_force_cross(zf_spatial v, zf_spatial f);
zf_spatial zf_apply(zf_matrix m, zf_spatial v);
zf_spatial zf_transpose_apply(zf_matrix m, zf_spatial f);
zf_matrix zf_transform(zf_vec offset, zf_vec unit_axis, double angle);
zf_matrix zf_inertia(double mass, zf_vec com, zf_vec moments);

bool zf_fk(const zf_model *, const zf_state *, zf_work *);
bool zf_aba(const zf_model *, const zf_state *, const zf_joints *tau,
            zf_work *, zf_joints *qdd);
bool zf_rnea(const zf_model *, const zf_state *, const zf_joints *qdd,
             zf_work *, zf_joints *tau);
bool zf_crba(const zf_model *, const zf_state *, zf_work *, zf_mass *);
bool zf_rk4(const zf_model *, const zf_state *, const zf_joints *tau,
            double dt, zf_work *, zf_state *next);
#endif
