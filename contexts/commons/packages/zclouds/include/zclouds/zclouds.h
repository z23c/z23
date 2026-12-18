/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCLOUDS_H
#define ZCLOUDS_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zclouds_vec;
typedef struct { zclouds_vec origin, direction; } zclouds_ray;
typedef struct { double ground, base, top; } zclouds_shell;
typedef struct { double start, end; } zclouds_span;
typedef struct {
    int count;
    bool blocked;
    zclouds_span spans[2];
} zclouds_path;

typedef enum { ZC_CUMULUS, ZC_STRATUS, ZC_ANVIL } zclouds_type;
typedef struct {
    double forward, backward, weight;
} zclouds_phase;
typedef struct {
    zclouds_phase phase;
    double a, b, c;
    unsigned octaves;
} zclouds_scatter;
typedef struct {
    zclouds_shell shell;
    zclouds_vec sun;
    zclouds_scatter scatter;
    double period, coverage, erosion, extinction, albedo, sunlight, cone, powder;
    uint32_t seed;
    zclouds_type type;
    unsigned steps, light_steps;
} zclouds_scene;
typedef struct { double radiance, transmission; } zclouds_result;

zclouds_scene zclouds_default(void);
double zclouds_density(zclouds_vec tiles, double height, zclouds_type type,
                       double coverage, double erosion, uint32_t seed);
double zclouds_hg(double mu, zclouds_phase phase);
double zclouds_multiple(double mu, double tau, zclouds_scatter scatter);
zclouds_path zclouds_intersect(zclouds_shell shell, zclouds_ray ray);
zclouds_result zclouds_slab(double length, double extinction, double albedo,
                            double sunlight, double phase, unsigned steps);
double zclouds_sun(const zclouds_scene *scene, zclouds_vec point);
bool zclouds_render(const zclouds_scene *scene, const zclouds_ray *rays,
                    size_t count, zclouds_result *out, size_t capacity);

#endif
