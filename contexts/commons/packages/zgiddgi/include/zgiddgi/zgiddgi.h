/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGIDDGI_H
#define ZGIDDGI_H

#include <stddef.h>

typedef struct { double x, y, z; } zgi_vec;
typedef struct { double u, v; } zgi_uv;
typedef struct { double mean, mean2; } zgi_depth;
typedef enum { ZGI_ACTIVE, ZGI_ASLEEP, ZGI_INSIDE } zgi_state;
typedef struct {
    zgi_vec radiance;
    double distance;
    bool backface;
} zgi_ray;

typedef struct {
    zgi_vec offset;
    zgi_vec irradiance[8][8];
    zgi_depth depth[8][8];
    zgi_state state;
    bool ready;
} zgi_probe;

typedef struct {
    zgi_probe *probes;
    size_t nx, ny, nz, count;
    zgi_vec origin;
    double spacing;
} zgi_grid;

bool zgi_init(zgi_grid *g, zgi_probe *storage, size_t capacity,
              size_t nx, size_t ny, size_t nz, zgi_vec origin, double spacing);
bool zgi_encode(zgi_vec direction, zgi_uv *uv);
bool zgi_decode(zgi_uv uv, zgi_vec *direction);
bool zgi_position(const zgi_grid *g, size_t index, zgi_vec *position);
bool zgi_update(zgi_grid *g, size_t index, const zgi_ray *rays,
                size_t count, double hysteresis);
bool zgi_sample(const zgi_grid *g, zgi_vec position, zgi_vec normal, zgi_vec *out);
bool zgi_feedback(const zgi_grid *g, zgi_vec hit, zgi_vec normal,
                  zgi_vec direct, double albedo, zgi_vec *radiance);
#endif
