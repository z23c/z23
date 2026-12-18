/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGTAO_H
#define ZGTAO_H

typedef struct {
    float x, y, z;
} zgtao_vec3;
typedef struct {
    zgtao_vec3 bent;
    float visibility;
} zgtao_pixel;

/* Tightly packed linear +Z depth, +Y down. Zero depth means sky.
 * Focal length in square pixels, optical center at image center.
 * Radius, occluder thickness and bilateral sigma use view-space units. */
typedef struct {
    int width, height;
    float focal, radius, thickness;
    const float *depth;
} zgtao_view;

/* Conventional forward perspective depth in [0,1]. Invalid inputs return 0. */
float zgtao_linear_depth(float depth, float near_z, float far_z);
/* Valid view and in-bounds pixel required. Normals point toward the eye. */
zgtao_vec3 zgtao_position(const zgtao_view *view, int x, int y);
zgtao_vec3 zgtao_normal(const zgtao_view *view, int x, int y);

/* Arrays have width*height elements and must be disjoint. False on invalid
 * view, pointers or sigma. Denoise consumes pixels produced by render. */
bool zgtao_render(const zgtao_view *view, zgtao_pixel *out);
bool zgtao_denoise(const zgtao_view *view, const zgtao_pixel *in, float sigma, zgtao_pixel *out);

extern const char zgtao_compute_450[];
extern const char zgtao_fragment_330[];
#endif
