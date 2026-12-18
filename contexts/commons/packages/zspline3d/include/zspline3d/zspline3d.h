/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPLINE3D_H
#define ZSPLINE3D_H

#include <stddef.h>

typedef struct { double x, y, z; } zs_vec;
typedef enum { ZS_CENTRIPETAL, ZS_UNIFORM, ZS_CLAMPED } zs_kind;
typedef struct {
    const zs_vec *points;
    size_t count;
    zs_kind kind;
    bool closed;
    const double *weights;
    const double *breaks;
} zs_curve;

typedef struct {
    zs_vec p, d1, d2, d3;
    bool ok;
} zs_sample;

typedef struct { double u, s; } zs_node;
typedef struct {
    zs_curve curve;
    const zs_node *nodes;
    size_t count;
    double tolerance;
} zs_table;
typedef struct { zs_vec tangent, normal, binormal; bool ok; } zs_frame;

size_t zs_spans(zs_curve c);
zs_sample zs_eval(zs_curve c, double u);
double zs_curvature(zs_sample a);
double zs_torsion(zs_sample a);
zs_table zs_build(zs_curve c, zs_node *storage, size_t capacity, double tolerance);
double zs_inverse(zs_table table, double distance);
zs_frame zs_start(zs_vec tangent, zs_vec up);
zs_frame zs_transport(zs_frame previous, zs_vec tangent);
double zs_project(zs_curve c, zs_vec target, size_t samples_per_span);

#endif
