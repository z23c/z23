/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLENSOPTICS_H
#define ZLENSOPTICS_H

#include <stddef.h>

typedef enum {
    ZL_OK, ZL_INVALID, ZL_CAPACITY, ZL_ALIAS, ZL_RANGE, ZL_MISS, ZL_CLIPPED, ZL_TIR
} zl_status;

typedef struct { double nd, abbe; } zl_glass;
typedef struct {
    double radius, thickness, aperture;
    zl_glass after;
} zl_surface;
typedef struct {
    const zl_surface *surfaces;
    size_t count, capacity;
    zl_glass before;
} zl_lens;

typedef struct { double a, b, c, d; } zl_matrix;
typedef struct {
    zl_matrix matrix;
    size_t stop;
    double efl, bfd, front_plane, back_plane;
    double entrance, exit, diameter, exit_diameter, f_number;
} zl_system;
typedef struct { double x, y, z, dx, dy, dz; } zl_ray;
typedef struct { double sensor, coc, hyperfocal; } zl_focus;
typedef struct {
    double sensor[3], height[3];
    double longitudinal, lateral;
} zl_colour;

zl_status zl_index(zl_glass glass, double nm, double *out);
zl_status zl_abcd(zl_lens lens, double nm, zl_matrix *out);
zl_status zl_analyse(zl_lens lens, double nm, zl_system *out);
zl_status zl_trace(zl_lens lens, double nm, zl_ray ray, zl_ray *out);
zl_status zl_pull(zl_system system, double object, double sensor, double tolerance,
                  zl_focus *out);
zl_status zl_thin(double focal, double number, double object, double sensor,
                  double tolerance, zl_focus *out);
zl_status zl_rgb(zl_lens lens, double object, double height, zl_colour *out);

#endif
