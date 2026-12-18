/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRAYMARCH_H
#define ZRAYMARCH_H

#include <stddef.h>

typedef struct { double x, y, z; } zr_vec;
typedef enum { ZR_SPHERE, ZR_BOX, ZR_CAPSULE, ZR_TORUS, ZR_CYLINDER, ZR_PLANE } zr_kind;
typedef struct {
    zr_kind kind;
    zr_vec center, angles, extent;
    double scale, radius;
} zr_shape;

typedef enum { ZR_UNION, ZR_INTERSECTION, ZR_SUBTRACTION } zr_op;
typedef enum { ZR_POLY, ZR_EXP } zr_curve;
typedef struct { double distance, h; } zr_blend;
double zr_sdf(zr_shape shape, zr_vec point);
/* For fixed width and 1-Lipschitz inputs, f = result.distance is 1-Lipschitz.
 * Where differentiable, grad f = h grad a + (1-h) grad b, with h in [0,1]
 * and b replaced by -b for subtraction. Thus |grad f| <= 1 and |f| bounds
 * distance to its own zero set from below, safe for zr_trace without tunneling.
 * Smooth intersection and subtraction shrink the solid inward, raising the
 * hard max field by up to width/4 (ZR_POLY) or width*ln(2) (ZR_EXP).
 * This field can overestimate distance to the hard boundary. */
zr_blend zr_csg(double a, double b, zr_op op, zr_curve curve, double width);

typedef double (*zr_field)(const void *context, zr_vec point);
typedef struct { zr_field sample; const void *context; } zr_scene;
typedef struct { zr_vec origin, direction; double near_t, far_t, epsilon; unsigned budget; } zr_ray;
typedef enum { ZR_INVALID, ZR_HIT, ZR_MISS, ZR_LIMIT } zr_status;
typedef struct {
    zr_status status;
    double t;
    zr_vec point;
    unsigned samples, fallbacks;
} zr_hit;

zr_hit zr_trace(zr_scene scene, zr_ray ray, double omega);
zr_vec zr_normal(zr_scene scene, zr_vec point, double delta);
double zr_shadow(zr_scene scene, zr_ray ray, double sharpness);
double zr_ao(zr_scene scene, zr_vec point, zr_vec normal, double spacing, unsigned taps);
bool zr_batch(zr_scene scene, const zr_vec *points, size_t count, double *out, size_t capacity);

#endif
