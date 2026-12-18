// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#ifndef ZVOLUMETRICGPU_H
#define ZVOLUMETRICGPU_H

#include <stddef.h>
#include <stdint.h>

#define ZVG_MAX_LIGHTS 16

typedef struct { float x, y, z; } zvg_vec;
typedef struct { zvg_vec rgb; float transmission; } zvg_sample;
typedef struct { float m[16]; } zvg_matrix; // column major
typedef struct {
    unsigned width, height, slices;
    float near_z, far_z, tan_x, tan_y;
} zvg_grid;

typedef struct {
    const float *depth; // null disables comparison
    unsigned width, height;
    zvg_matrix view_to_shadow; // homogeneous texture coordinates [0,1]
    float bias;
} zvg_shadow;

typedef struct {
    zvg_vec position, intensity, direction;
    float cutoff; // -1 for omnidirectional, else cosine of spot half angle
    float flash_hz, phase_cycles;
    zvg_shadow shadow;
} zvg_light;

typedef struct {
    zvg_grid grid;
    float extinction, albedo, anisotropy;
    zvg_vec ambient;
    float snow; // fractional modulation of extinction, [0,1]
    float seconds;
    uint32_t frame;
    const zvg_light *lights;
    size_t light_count;
    zvg_matrix view_to_previous; // affine, same projection
    float history_weight; // [0,1), zero resets history
} zvg_scene;

size_t zvg_count(zvg_grid grid); // zero on invalid grid or byte overflow
float zvg_depth(zvg_grid grid, unsigned boundary);
float zvg_phase(float cosine, float g);

// Distinct x-fastest arrays of count elements. History stores incident RGB
// before albedo. Previous may be null on reset. Faces store integrated fog.
bool zvg_render(const zvg_scene *scene, const zvg_vec *previous,
                zvg_vec *history, zvg_sample *faces, size_t count);

extern const char zvg_compute_450[];
extern const char zvg_fragment_330[];

#endif
