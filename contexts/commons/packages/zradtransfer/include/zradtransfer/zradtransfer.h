/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRADTRANSFER_H
#define ZRADTRANSFER_H

#include <stddef.h>

typedef struct { double x, y, z; } zr_vec;
typedef struct {
    size_t count;
    zr_vec v[4];
    double emission[3], rho[3];
} zr_patch;

typedef struct {
    double area, b[3], unshot[3];
} zr_state;

typedef struct {
    const zr_patch *patch;
    size_t n;
    double *f;
    size_t factors;
    zr_state *state;
    size_t states;
} zr_scene;

typedef bool (*zr_visible)(size_t i, size_t j, void *context);
typedef enum { ZR_SWEEP, ZR_SHOOT } zr_method;
typedef enum { ZR_OK, ZR_LIMIT, ZR_INVALID, ZR_RANGE } zr_status;
typedef struct {
    size_t steps, first_shot;
    double residual, ambient[3], emitted[3], absorbed[3], escaped[3];
} zr_report;

zr_status zr_build(zr_scene scene, zr_visible visible, void *context);
zr_status zr_solve(zr_scene scene, zr_method method, size_t limit,
                   double tolerance, zr_report *report);
#endif
