/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCCD_H
#define ZCCD_H

#include <stddef.h>

#define ZCCD_VERTICES 64

typedef struct { double x, y, z; } zccd_vec;
typedef enum { ZCCD_SPHERE, ZCCD_BOX, ZCCD_CAPSULE, ZCCD_HULL, ZCCD_PLANE } zccd_kind;
typedef enum { ZCCD_LIMIT = -2, ZCCD_INVALID, ZCCD_MISS, ZCCD_HIT } zccd_status;

typedef struct {
    zccd_kind kind;
    zccd_vec center, velocity, omega;
    zccd_vec half; /* Box extents, capsule half segment or plane normal. */
    double radius;
    size_t count;
    zccd_vec vertices[ZCCD_VERTICES];
} zccd_body;

typedef struct {
    double time, distance;
    zccd_vec normal; /* From first body toward second. */
} zccd_contact;

typedef struct {
    zccd_contact contact;
    zccd_vec center[2], velocity[2];
    double rotation_time;
} zccd_frame;

zccd_status zccd_distance(const zccd_body *a, const zccd_body *b, double time,
                          zccd_contact *out);
zccd_status zccd_sweep(const zccd_body *a, const zccd_body *b, double duration,
                       zccd_contact *out);
zccd_status zccd_speculate(const zccd_body *a, const zccd_body *b, double duration,
                           double skin, zccd_contact *out);
zccd_status zccd_step(const zccd_body *a, const zccd_body *b, double duration,
                      double inverse_a, double inverse_b, double restitution,
                      zccd_frame *out);
#endif
