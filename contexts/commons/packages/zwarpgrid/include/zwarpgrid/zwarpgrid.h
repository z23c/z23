/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWARPGRID_H
#define ZWARPGRID_H
#include <stddef.h>

enum { ZW_VERTICES = 512, ZW_FACES = 1024, ZW_LANDMARKS = 64 };
typedef struct { double v[3]; } zw_point;
typedef struct { size_t i[3]; } zw_face;
typedef struct { size_t index; zw_point target; } zw_handle;
typedef struct { double a[3][3]; } zw_matrix;
typedef struct { size_t i, j; double weight; } zw_edge;
typedef enum { ZW_UNIFORM, ZW_COTANGENT } zw_mode;

typedef struct {
    size_t count, edges;
    int dim;
    double energy;
    zw_point position[ZW_VERTICES], rest[ZW_VERTICES];
    bool pinned[ZW_VERTICES];
    zw_edge edge[3 * ZW_FACES];
    zw_matrix rotation[ZW_VERTICES];
    zw_point previous[ZW_VERTICES], residual[ZW_VERTICES];
    zw_point direction[ZW_VERTICES], product[ZW_VERTICES];
} zw_mesh;

typedef struct {
    size_t count;
    int dim;
    double energy, scale;
    zw_point origin, center[ZW_LANDMARKS], coeff[ZW_LANDMARKS + 4];
    double system[ZW_LANDMARKS + 4][ZW_LANDMARKS + 7];
} zw_spline;

bool zw_init(zw_mesh *mesh, int dim, size_t count, const zw_point *rest,
             size_t faces, const zw_face *triangles, zw_mode mode,
             size_t pins, const zw_handle *handles);
bool zw_step(zw_mesh *mesh);
bool zw_fit(zw_spline *s, int dim, size_t count, const zw_point *source,
            const zw_point *target, double lambda);
bool zw_warp(const zw_spline *s, const zw_point *input, zw_point *output);
#endif
