/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZELASTIC_H
#define ZELASTIC_H
#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } ze_vec;
typedef struct { ze_vec c[3]; } ze_mat; /* columns */
typedef struct { ze_mat u, v; double sigma[3]; } ze_factors;
typedef enum { ZE_SAND, ZE_J2 } ze_model;
typedef enum { ZE_ELASTIC, ZE_APEX, ZE_SHEAR } ze_branch;

typedef struct {
    ze_model model;
    double young, poisson, friction, cohesion, yield, hardening;
} ze_material;

typedef struct { ze_mat fp; double accumulated; } ze_state;
typedef struct {
    ze_mat fe, tau;
    ze_state state;
    ze_branch branch;
    double strain[3], strength, residual;
    bool clamped;
} ze_result;

#define ZE_IDENTITY ((ze_mat){{{1,0,0},{0,1,0},{0,0,1}}})

bool ze_svd(ze_mat f, ze_factors *out);
/* Capacity counts result slots. All pointer arguments must be disjoint.
   Failure leaves the output unchanged. */
bool ze_step(const ze_material *material, const ze_mat *trial,
             const ze_state *old, ze_result *out, size_t capacity);
uint64_t ze_digest(const ze_result *result);

#endif
