/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGIPROBE_H
#define ZGIPROBE_H

#include <stddef.h>

typedef struct { double x, y, z; } zgi_vec;
typedef struct { double r, g, b, a; } zgi_rgba;
typedef struct {
    zgi_rgba face[6];
    union { size_t child[8]; zgi_rgba voxel[8]; };
} zgi_brick;
typedef struct {
    zgi_brick *pool;
    size_t capacity, used;
    unsigned depth;
    double size;
    bool ready;
} zgi_grid;
typedef struct { zgi_rgba light; double ao; bool valid; } zgi_result;

bool zgi_init(zgi_grid *g, zgi_brick *pool, size_t capacity, unsigned depth, double size);
bool zgi_set(zgi_grid *g, unsigned x, unsigned y, unsigned z, zgi_rgba straight);
bool zgi_build(zgi_grid *g);
zgi_result zgi_sample(const zgi_grid *g, zgi_vec position, zgi_vec direction, double mip);
zgi_result zgi_trace(const zgi_grid *g, zgi_vec origin, zgi_vec direction,
                     double aperture, double range);
zgi_result zgi_diffuse(const zgi_grid *g, zgi_vec origin, zgi_vec normal, double range);
zgi_result zgi_specular(const zgi_grid *g, zgi_vec origin, zgi_vec normal,
                        zgi_vec view, double aperture, double range);
#endif
