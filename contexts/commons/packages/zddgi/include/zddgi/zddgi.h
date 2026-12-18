/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDDGI_H
#define ZDDGI_H
#include <stddef.h>
enum { ZDDGI_SIDE = 8, ZDDGI_TEXELS = 64 };
typedef struct {
    float x, y, z;
} zddgi_vec;
typedef struct {
    float u, v;
} zddgi_uv;
typedef struct {
    zddgi_vec direction, radiance;
    float distance;
    bool backface;
} zddgi_ray;
typedef struct {
    zddgi_vec irradiance;
    float mean, second;
} zddgi_texel;
typedef struct {
    zddgi_texel map[ZDDGI_TEXELS];
    zddgi_vec offset;
    bool active;
} zddgi_probe;

/* Unit directions, signed coordinates in [-1,1]. */
zddgi_uv zddgi_encode(zddgi_vec direction);
zddgi_vec zddgi_decode(zddgi_uv uv);
float zddgi_visibility(float mean, float second, float distance);
/* Zero initialize. Trace uniform sphere rays from corner + offset.
 * Inactive probes need a retrace after relocation. False means invalid input. */
bool zddgi_update(zddgi_probe *probe, const zddgi_ray *rays, size_t count, float spacing,
                  float hysteresis);
/* World units from cell minimum. Corner bits x=1,y=2,z=4. */
zddgi_vec zddgi_sample(const zddgi_probe cell[8], zddgi_vec position, zddgi_vec normal,
                       float spacing);
extern const char zddgi_glsl330[];
extern const char zddgi_glsl450[];
#endif
