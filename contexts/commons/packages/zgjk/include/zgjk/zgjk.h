/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGJK_H
#define ZGJK_H

#include <stddef.h>
#include <stdint.h>

#define ZGJK_MAX_POINTS 4096

typedef struct { double x, y, z; } zgjk_vec;
typedef struct { double x, y, z, w; } zgjk_quat;
typedef enum {
    ZGJK_SPHERE, ZGJK_CAPSULE, ZGJK_BOX, ZGJK_CYLINDER, ZGJK_CONE, ZGJK_HULL
} zgjk_kind;

typedef struct {
    zgjk_kind kind;
    zgjk_vec center;
    zgjk_quat rotation;
    zgjk_vec half;
    double radius, half_height;
    const zgjk_vec *points;
    size_t count, capacity;
} zgjk_shape;

typedef struct {
    zgjk_vec a, b, normal;
    double distance, depth, time;
} zgjk_result;

typedef enum { ZGJK_OK, ZGJK_INVALID, ZGJK_LIMIT, ZGJK_MISS } zgjk_status;

zgjk_status zgjk_support(const zgjk_shape *shape, zgjk_vec direction, zgjk_vec *out);
zgjk_status zgjk_query(const zgjk_shape *a, const zgjk_shape *b, zgjk_result *out);
zgjk_status zgjk_cast(const zgjk_shape *a, const zgjk_shape *b,
                      zgjk_vec motion_a, zgjk_result *out);
uint64_t zgjk_digest(const zgjk_result *result);
#endif
