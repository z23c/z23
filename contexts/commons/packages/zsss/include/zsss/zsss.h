/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSSS_H
#define ZSSS_H

#include <stddef.h>

typedef struct { double c[3]; } zsss_rgb;

double zsss_scale(double albedo);
double zsss_profile(double albedo, double radius, double d);
double zsss_cdf(double radius, double d);
double zsss_sample(double u, double d);
double zsss_transmission(double extinction, double thickness);

/* Symmetric half kernel, center first. Distances are measured in pixels. */
bool zsss_kernel(zsss_rgb *weights, size_t capacity, size_t radius, zsss_rgb d);

/* Row-major planes with a common pixel capacity. Depth may be absent. */
bool zsss_filter(zsss_rgb *out, zsss_rgb *scratch, const zsss_rgb *in,
                 const double *depth, size_t capacity, size_t width, size_t height,
                 const zsss_rgb *weights, size_t count, double depth_sigma);

#endif
