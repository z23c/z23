/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSKINSSS_H
#define ZSKINSSS_H

#include <stddef.h>

typedef struct { double c[3]; } zskinsss_rgb;
typedef struct { double profile, pdf, cdf; } zskinsss_radial;
typedef struct { double specular, diffuse; } zskinsss_brdf;
typedef struct { double oil, pore, oil_weight, f0; } zskinsss_surface;

/* Radius and diffusion length share units. The area density is singular at zero. */
bool zskinsss_eval(double radius, double d, double albedo, zskinsss_radial *out);
bool zskinsss_sample(double u, double d, double *radius);
bool zskinsss_lookup(double nl, double curvature, zskinsss_rgb d, zskinsss_rgb *out);

/* Odd, centered taps at one pixel intervals. Image buffers are tightly packed.
   Capacity counts elements in each image. Depth uses a linear metric. */
bool zskinsss_kernel(zskinsss_rgb d, double pitch, size_t count,
                     zskinsss_rgb *weights, size_t capacity);
bool zskinsss_blur(const zskinsss_rgb *src, const double *depth, size_t width,
                   size_t height, size_t capacity, const zskinsss_rgb *weights,
                   size_t count, double guard, zskinsss_rgb *tmp, zskinsss_rgb *dst);

/* Positive view and light cosines, relative azimuth cosine, scalar albedo.
   Results are BRDF values per steradian. */
bool zskinsss_shade(zskinsss_surface s, double nv, double nl, double cos_phi,
                    double albedo, zskinsss_brdf *out);

#endif
