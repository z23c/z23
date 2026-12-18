/* Copyright 2026 Rhett Creighton.
 * Sparse volume storage and geometry interface. */
#ifndef ZVOXELSDF_H
#define ZVOXELSDF_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zv_vec;
typedef struct { double d[512]; } zv_brick;
typedef double (*zv_field)(zv_vec p, const void *context);
typedef struct {
    size_t nx, ny, nz;
    uint32_t *pages;
    size_t page_count;
    zv_brick *pool;
    size_t capacity;
    zv_field field;
    const void *context;
    double lipschitz;
} zv_spec;
typedef struct { zv_spec spec; size_t used; } zv_grid;

double zv_sphere(zv_vec p, zv_vec center, double radius);
double zv_box(zv_vec p, zv_vec center, zv_vec half_extent);
double zv_union(double a, double b, double k);
double zv_intersection(double a, double b, double k);
double zv_subtract(double a, double b, double k);

bool zv_build(zv_grid *grid, zv_spec spec);
double zv_sample(const zv_grid *grid, zv_vec p);
zv_vec zv_normal(const zv_grid *grid, zv_vec p, double h);

typedef struct {
    zv_vec origin, direction;
    double start, end, epsilon;
    unsigned steps;
} zv_ray;
double zv_trace(const zv_grid *grid, zv_ray ray);
double zv_shadow(const zv_grid *grid, zv_ray ray, double sharpness);
double zv_ao(const zv_grid *grid, zv_vec p, zv_vec normal, double radius,
             unsigned taps);

#endif
