/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHARMONIC_H
#define ZHARMONIC_H
#include <stddef.h>

typedef struct { double x, y, z; } zh_vec;
typedef struct { size_t i[3]; } zh_face;
typedef struct {
    const zh_vec *v;
    size_t nv;
    const zh_face *f;
    size_t nf;
} zh_cage;

/* Closed, outward oriented triangular surface. Capacities count elements.
   Outputs must be disjoint from inputs. Discard outputs on failure. */
bool zh_mvc(zh_cage cage, zh_vec point, double *weights, size_t capacity);
/* Interior points. Each row holds nv vertex then nf face coefficients. */
bool zh_green(zh_cage cage, zh_vec point, double *weights, size_t capacity);
/* Produce stretched unit normals once per pose. */
bool zh_normals(zh_cage rest, const zh_vec *pose, size_t vertices,
                zh_vec *normals, size_t capacity);
/* Packed rows. For mean values pass NULL and zero for the normals. */
bool zh_deform(const zh_vec *pose, size_t nv, const zh_vec *normals, size_t nf,
               const double *rows, size_t coefficients, size_t count,
               zh_vec *output, size_t capacity);
#endif
