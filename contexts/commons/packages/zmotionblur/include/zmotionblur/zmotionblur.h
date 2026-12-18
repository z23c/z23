/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMOTIONBLUR_H
#define ZMOTIONBLUR_H

#include <stddef.h>

typedef struct { double x, y; } zmb_vec;
typedef struct { double r, g, b; } zmb_rgb;
typedef struct {
    zmb_rgb color;
    double depth;
    zmb_vec camera, object;
} zmb_pixel;

typedef struct {
    size_t width, height, tile, pairs;
    double radius, shutter, depth_range;
} zmb_settings;

/* Element counts. Zero indicates invalid settings. */
size_t zmb_workspace(zmb_settings settings);

/* Disjoint row-major buffers. Work holds pixel, tile and neighborhood vectors.
   Invalid input returns false before any writes. */
bool zmb_render(zmb_settings settings, const zmb_pixel *input, size_t pixels,
                zmb_vec *work, size_t vectors, zmb_rgb *output, size_t colors);

#endif
