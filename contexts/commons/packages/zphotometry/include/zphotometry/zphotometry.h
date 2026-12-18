/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPHOTOMETRY_H
#define ZPHOTOMETRY_H

#include <stddef.h>

#define ZPHOTOMETRY_PI 3.14159265358979323846
#define ZPHOTOMETRY_AXIS_MAX 4096u

/* Scalars return NaN on error. Cone width is the full opening in radians. */
double zphotometry_cone_sr(double width);
double zphotometry_cd(double lm, double sr);
double zphotometry_lm(double cd, double sr);
double zphotometry_point_lux(double lm, double distance);
double zphotometry_ray_lux(double cd, double distance, double incidence_cos);
double zphotometry_directional_lux(double normal_lux, double incidence_cos);
double zphotometry_received_lm(double lux, double area);
double zphotometry_lux(double received_lm, double area);
double zphotometry_nits(double lm, double area);
double zphotometry_area_lm(double nits, double area);
double zphotometry_area_cd(double nits, double area, double emission_cos);

/* Increasing radians. Theta rows, phi columns, implicit periodic seam.
   Each axis holds count elements. Capacity counts candela elements. */
typedef struct {
    size_t rows, cols, capacity;
    const double *theta, *phi, *cd;
} zphotometry_web;

double zphotometry_sample(const zphotometry_web *web, double theta, double phi);
double zphotometry_flux(const zphotometry_web *web);

typedef struct {
    double ev100, max_nits, multiplier;
} zphotometry_exposure;

typedef struct {
    double r, g, b;
} zphotometry_rgb;

/* Failed calls leave the result unchanged. */
bool zphotometry_camera(double f_number, double seconds, double iso, double q,
                        zphotometry_exposure *out);
bool zphotometry_cct(double kelvin, zphotometry_rgb *out);

#endif
