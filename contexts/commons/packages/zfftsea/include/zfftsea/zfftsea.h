/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFFTSEA_H
#define ZFFTSEA_H
#include <stddef.h>
#include <stdint.h>

typedef struct { double re, im; } sea_complex;
typedef struct { double x, y, z; } sea_vec;
typedef struct {
    sea_vec displacement, velocity, normal;
    double jacobian;
    bool foam;
} sea_point;
typedef enum { SEA_PHILLIPS, SEA_JONSWAP } sea_model;
typedef struct {
    size_t n;
    double length, gravity, wind_speed, heading, scale, chop, foam_limit;
    uint64_t seed;
    sea_model model;
} sea_config;
enum { SEA_PLANES = 11 };
typedef struct {
    sea_point *points;
    size_t count;
    sea_complex *scratch;
    size_t capacity;
} sea_buffers;

bool sea_fft(sea_complex *values, size_t count, size_t n, bool inverse);
double sea_omega(double gravity, double k);
bool sea_frame(sea_config config, double time, sea_buffers buffers);
bool sea_sample(const sea_point *points, size_t count, size_t n, double length,
                double x, double y, sea_point *out);

typedef struct {
    sea_vec position, velocity, spin;
    double q[4];
} sea_body;
typedef struct {
    sea_vec size;
    double density, water_density, gravity, drag, added_mass;
    unsigned divisions;
} sea_box;
typedef struct {
    const sea_point *points;
    size_t count, n;
    double length;
} sea_water;

bool sea_step(sea_body *body, sea_box box, sea_water water, double dt);
#endif
