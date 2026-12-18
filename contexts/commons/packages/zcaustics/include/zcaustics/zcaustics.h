/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCAUSTICS_H
#define ZCAUSTICS_H

#include <stddef.h>

enum zc_material { ZC_CROWN_GLASS, ZC_FLINT_GLASS, ZC_DIAMOND, ZC_WATER };
enum zc_surface { ZC_FLAT, ZC_WAVE, ZC_LENS, ZC_PRISM };
enum zc_filter { ZC_EPANECHNIKOV, ZC_CONE };
enum { ZC_LIMIT = 8192, ZC_SIDE = 32, ZC_K = 32 };

typedef struct { double x, y, z; } zc_vec;
typedef struct {
    zc_vec reflected, transmitted;
    double r, t;
    bool tir;
} zc_split;

typedef struct {
    enum zc_material material;
    enum zc_surface surface;
    double aperture, distance, shape;
    double low_nm, high_nm, power;
} zc_scene;

typedef struct { double x, y, nm, flux; } zc_hit;
typedef struct { double irradiance, r, g, b; } zc_pixel;
typedef struct {
    size_t head[ZC_SIDE * ZC_SIDE], next[ZC_LIMIT];
} zc_grid;

typedef struct {
    double half_width;
    size_t side, k;
    enum zc_filter filter;
} zc_image;

double zc_index(enum zc_material material, double nm);
bool zc_snell(zc_vec incident, zc_vec normal, double from, double to, zc_split *out);
bool zc_emit(const zc_scene *scene, size_t count, zc_hit *hits, size_t capacity);
bool zc_render(const zc_image *image, const zc_hit *hits, size_t count,
               zc_grid *grid, zc_pixel *pixels, size_t capacity);
#endif
