/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFEATHER_H
#define ZFEATHER_H
#include <stddef.h>

typedef struct { double v[3]; } zf_vec;
typedef struct { double a[3][3]; } zf_mat;
typedef struct { double v[6]; } zf_spatial;
typedef struct { double a[6][6]; } zf_matrix;

typedef enum { ZF_REVOLUTE, ZF_PRISMATIC } zf_joint;
typedef struct {
    int parent;
    zf_joint joint;
    zf_vec axis, offset, center;
    zf_mat rotation, inertia;
    double mass;
} zf_body;

typedef struct {
    zf_matrix x, ia;
    zf_spatial s, v, c, a, f, u;
    double pivot, drive, result;
    size_t first, next, order;
} zf_work;

typedef struct {
    size_t n;
    const zf_body *body;
    zf_vec gravity;
    zf_work *work;
    size_t capacity;
} zf_model;

zf_spatial zf_cross(zf_spatial velocity, zf_spatial motion);
zf_spatial zf_cross_force(zf_spatial velocity, zf_spatial force);
zf_matrix zf_transform(zf_mat rotation, zf_vec offset);
zf_matrix zf_inertia(double mass, zf_vec center, zf_mat inertia);
zf_spatial zf_apply(zf_matrix x, zf_spatial v);
zf_spatial zf_pull(zf_matrix x, zf_spatial f);
zf_matrix zf_congruence(zf_matrix x, zf_matrix inertia);

bool zf_rnea(const zf_model *m, const double *q, const double *qd,
             const double *qdd, double *tau, size_t count);
bool zf_aba(const zf_model *m, const double *q, const double *qd,
            const double *tau, double *qdd, size_t count);
bool zf_crba(const zf_model *m, const double *q, double *matrix, size_t count);
#endif
