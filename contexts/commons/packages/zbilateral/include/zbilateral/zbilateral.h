/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZBILATERAL_H
#define ZBILATERAL_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zb_vec;
typedef struct {
    zb_vec rgb, normal;
    double depth, dx, dy;
} zb_sample;

typedef struct { zb_vec rgb; double variance; } zb_band;
typedef struct {
    zb_vec mean, normal;
    double depth, mu1, mu2;
    uint32_t count;
    zb_band band[2];
} zb_pixel;

typedef struct {
    size_t width, height;
    unsigned levels;
    double depth_limit, normal_limit, phi_z, phi_n, phi_l;
} zb_config;

typedef struct {
    double rmse, input_variance, output_variance;
    uint64_t digest;
} zb_metrics;

zb_config zb_defaults(size_t width, size_t height);

/* Arrays are disjoint and span capacity pixels. Previous has matching
   dimensions or is null on reset. Round (x+dx,y+dy) to the nearest
   previous pixel, with ties away from zero.
   The result is in out[i].band[c.levels % 2]. */
bool zb_filter(zb_config c, size_t capacity, const zb_sample *input,
               const zb_pixel *previous, zb_pixel *out);

/* Compare filtered RGB with a reference and measure spatial luma variance. */
bool zb_measure(zb_config c, size_t capacity, const zb_sample *input,
                const zb_pixel *out, const zb_vec *reference, zb_metrics *result);

#endif
