/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSKYATMOS_H
#define ZSKYATMOS_H
#include <stddef.h>

typedef struct { double x, y, z; } zsky_vec;
typedef struct { double c[3]; } zsky_rgb;
typedef struct {
    zsky_rgb trans[65][129], psi[25][41];
    unsigned ready;
} zsky_tables;
typedef struct {
    zsky_rgb light, transmission;
    double path_m;
    bool ground;
} zsky_result;

/* Lengths in metres. Local up is +Z. Directions point away from the eye. */
bool zsky_build(zsky_tables *tables, size_t bytes);
/* Direct sunlight includes planetary shadow. */
bool zsky_sun(const zsky_tables *tables, double altitude, double cosine, zsky_rgb *out);
/* Atmospheric transmission ends at the first ground intersection. */
bool zsky_segment(double altitude, double cosine, double distance, zsky_rgb *out);
/* Ground reports a surface hit within distance. Light excludes surface emission. */
bool zsky_view(const zsky_tables *tables, double altitude, zsky_vec view,
               zsky_vec sun, double distance, bool multiple, zsky_result *out);
#endif
