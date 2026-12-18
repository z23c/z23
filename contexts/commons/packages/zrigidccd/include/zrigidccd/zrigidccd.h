/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRIGIDCCD_H
#define ZRIGIDCCD_H

#include <stddef.h>
#include <stdint.h>

#define ZRIGIDCCD_MAX_VERTICES 128
#define ZRIGIDCCD_MAX_STEPS 4096
#define ZRIGIDCCD_MAX_SWEEP_RAD 256.0

typedef struct { double x, y, z; } zrigidccd_vec;
typedef struct { double x, y, z, w; } zrigidccd_quat;
typedef enum {
    ZRIGIDCCD_SPHERE, ZRIGIDCCD_CAPSULE, ZRIGIDCCD_OBB, ZRIGIDCCD_HULL
} zrigidccd_kind;

typedef struct {
    zrigidccd_kind kind;
    zrigidccd_vec position, velocity, omega;
    zrigidccd_quat rotation;
    double radius, half_length; /* Capsule segment lies on local X. */
    zrigidccd_vec half;         /* Box half extents. */
    const zrigidccd_vec *vertices;
    size_t count, capacity;
} zrigidccd_body;

typedef enum {
    ZRIGIDCCD_SEPARATED, ZRIGIDCCD_HIT, ZRIGIDCCD_INITIAL_OVERLAP,
    ZRIGIDCCD_MISS, ZRIGIDCCD_INVALID, ZRIGIDCCD_LIMIT
} zrigidccd_status;

typedef struct {
    zrigidccd_status status;
    unsigned iterations;
    double time, distance;
    zrigidccd_vec a, b, point, normal; /* Normal points from A toward B. */
} zrigidccd_result;

/* Each body must satisfy ||omega|| * dt <= 256 radians per step.
 * Distance uses time as dt. Exceeding the bound returns INVALID without writing *out. */
zrigidccd_status zrigidccd_distance(const zrigidccd_body *a, const zrigidccd_body *b,
                                     double time, zrigidccd_result *out);
zrigidccd_status zrigidccd_sweep(const zrigidccd_body *a, const zrigidccd_body *b,
                                  double dt, double tolerance, zrigidccd_result *out);
uint64_t zrigidccd_digest(const zrigidccd_result *result);
#endif
