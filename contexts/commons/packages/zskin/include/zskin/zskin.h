// SPDX-License-Identifier: Apache-2.0
#ifndef ZSKIN_H
#define ZSKIN_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zskn_vec;
typedef struct { double r, g, b; } zskn_rgb;

// Scalar profile for r > 0. Invalid scalar inputs return NAN.
double zskn_profile(double r, double d, double albedo);
// Write 2*radius+1 symmetric RGB taps. Apply albedo once after both passes.
bool zskn_kernel(zskn_rgb d, double pitch, size_t radius, zskn_rgb *taps);
// Cosine of incidence and cosine to the mirror direction, respectively.
double zskn_specular(double incidence, double mirror);

// Directions point away from the fiber. Positive elevation is tipward.
// Angles in radians, absorption per unit diameter.
typedef struct {
    double elevation, azimuth;
} zskn_direction;
typedef struct {
    double tilt, width;
    zskn_rgb absorption;
} zskn_fiber;
typedef struct {
    double r;
    zskn_rgb tt, trt;
} zskn_lobes;

bool zskn_hair(zskn_fiber fiber, zskn_direction wi, zskn_direction wo,
               zskn_lobes *out);

// Unit directions away from the leaf. Coefficients are per wavelength.
bool zskn_leaf(double albedo, double transmission, zskn_vec normal,
               zskn_vec light, zskn_vec view, double *out);
// Rotate a rest offset about its parent. Height and strength in [0,1].
bool zskn_bend(zskn_vec rest, double height, double strength,
               double seconds, double phase, zskn_vec *out);

// Packed qualification samples, not a cryptographic hash.
uint64_t zskn_digest(void);

#endif
