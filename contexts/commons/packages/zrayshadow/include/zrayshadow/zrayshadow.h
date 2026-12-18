/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRAYSHADOW_H
#define ZRAYSHADOW_H

#include <stddef.h>

typedef struct {
    double m1, m2, m3, m4;
} zrayshadow_moments;

typedef struct {
    const double *depth;
    size_t width, height;
} zrayshadow_map;

typedef struct {
    double blocker, penumbra, visibility;
} zrayshadow_result;

typedef struct {
    double x, y;
} zrayshadow_point;

/* Failure leaves the destination unchanged. Inputs are read before writing. */
bool zrayshadow_msm4(const zrayshadow_moments *moments, double receiver,
                     double alpha, double *visibility);
bool zrayshadow_pcss(const zrayshadow_map *map, zrayshadow_point center,
                     double receiver, double light_width, double search_radius,
                     zrayshadow_result *result);
bool zrayshadow_split(double near_plane, double far_plane, unsigned index,
                      unsigned count, double lambda, double *distance);
bool zrayshadow_snap(const zrayshadow_point *center, double extent,
                     unsigned resolution, zrayshadow_point *snapped);

#endif
