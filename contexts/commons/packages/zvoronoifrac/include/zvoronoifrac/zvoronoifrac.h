/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVORONOIFRAC_H
#define ZVORONOIFRAC_H
#include <stddef.h>
#include <stdint.h>

enum { ZVF_SITES = 24, ZVF_PLANES = 10, ZVF_FACES = 40, ZVF_WALL = -1 };
typedef struct { double x, y, z; } zvf_vec;
typedef struct { zvf_vec point, normal; } zvf_plane;
typedef struct {
    zvf_vec low, high;
    size_t count;
    zvf_plane cuts[ZVF_PLANES];
} zvf_body;

typedef struct {
    int neighbor, count;
    zvf_vec vertex[ZVF_FACES];
} zvf_face;

typedef struct {
    double volume;
    zvf_vec centroid;
    double inertia[3][3], area[ZVF_SITES];
    int count;
    zvf_face face[ZVF_FACES];
} zvf_shard;

bool zvf_fracture(const zvf_body *body, const zvf_vec *sites, size_t count,
                  zvf_shard *out, size_t capacity);
size_t zvf_seed(const zvf_body *body, zvf_vec impact, double radius,
                double stress, double threshold, uint64_t seed,
                zvf_vec *sites, size_t capacity);
#endif
