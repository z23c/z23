/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHETEROVOL_H
#define ZHETEROVOL_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double v[3]; } zh_vec;
typedef double (*zh_density)(zh_vec point, const void *context);

typedef struct {
    /* Unit cells, x fastest. Capacity counts bounds. Zero means vacuum. */
    size_t n[3], capacity;
    const double *majorant;
    /* The callback must stay within the current cell bound. */
    zh_density density;
    const void *context;
} zh_grid;

typedef struct { zh_vec origin, direction; double length; } zh_ray;
typedef enum { ZH_ERROR, ZH_EXIT, ZH_HIT, ZH_STOP } zh_status;
typedef struct {
    zh_status status;
    double distance, weight;
    zh_vec point;
    uint64_t seed;
} zh_sample;

typedef struct {
    zh_ray ray;
    zh_vec throughput;
    uint64_t seed;
    size_t depth;
    zh_status status;
} zh_path;

/* Only ZH_HIT supplies a point. Exit weights estimate transmission. */
zh_sample zh_delta(const zh_grid *grid, zh_ray ray, uint64_t seed);
zh_sample zh_ratio(const zh_grid *grid, zh_ray ray, uint64_t seed);
double zh_pdf(double g, double cosine);
double zh_cosine(double g, double u);
/* Repeat on ZH_HIT. Length applies independently to each bounce. */
zh_path zh_step(const zh_grid *grid, zh_path path, zh_vec albedo, double g, size_t rr_depth);

#endif
