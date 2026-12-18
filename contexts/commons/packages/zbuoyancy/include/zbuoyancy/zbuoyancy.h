/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBUOYANCY_H
#define ZBUOYANCY_H

#include <stddef.h>

typedef struct { double x, y, z; } zb_vec;
typedef struct { zb_vec a, b, c; } zb_triangle;
/* Affine surfaces are exact. Waves use linear edge samples and a cap fan. */
typedef double (*zb_height)(double x, double z, const void *context);

typedef struct {
    zb_vec center_of_mass, velocity, omega;
    double density, gravity, water_y;
    zb_height height;
    const void *context;
    double pressure, friction, slam_length;
    double linear_damping, angular_damping;
} zb_body;

typedef struct {
    zb_triangle face;
    size_t source;
    double area;
    zb_vec pressure, friction, impulse;
} zb_patch;

typedef struct {
    size_t count;
    double volume, water_area, ixx, izz;
    double bm_x, bm_z, gm_x, gm_z;
    zb_vec center, buoyancy, righting;
    zb_vec drag, drag_torque, damping, damping_torque;
    zb_vec impulse, angular_impulse;
} zb_result;

typedef enum { ZB_OK, ZB_INVALID, ZB_CAPACITY, ZB_RANGE } zb_status;

/* Outward winding, world coordinates, y up. Supply up to two patches per face.
   The patch buffer is scratch on error. The result changes only on success. */
zb_status zb_evaluate(const zb_body *body, const zb_triangle *faces, size_t count,
                      zb_patch *patches, size_t capacity, zb_result *result);

#endif
