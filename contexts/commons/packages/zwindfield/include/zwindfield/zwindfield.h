/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWINDFIELD_H
#define ZWINDFIELD_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zw_vec;
typedef struct {
    zw_vec point, normal;
    double width;
} zw_wall;

bool zw_curl(zw_vec position, double time, uint64_t seed, zw_wall wall,
             zw_vec *velocity);
bool zw_log_wind(double height, double roughness, double friction,
                 double kappa, double *speed);
bool zw_filament(zw_vec position, zw_vec start, zw_vec end,
                 double circulation, double core, zw_vec *velocity);
bool zw_ring(zw_vec position, zw_vec center, zw_vec normal, double radius,
             double circulation, double core, size_t segments, zw_vec *velocity);

enum { ZW_MODES = 32 };
typedef enum { ZW_DRYDEN, ZW_VON_KARMAN } zw_spectrum;
typedef struct {
    double mode[ZW_MODES];
    double value;
} zw_gust;

bool zw_step(zw_gust *state, zw_spectrum spectrum, double dt, double speed,
             double length, double sigma, const double *normal, size_t count);

#endif
