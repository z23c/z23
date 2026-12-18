// SPDX-License-Identifier: Apache-2.0
#ifndef ZWATER_H
#define ZWATER_H

#include <stdint.h>

typedef struct { double x, y, z; } zwtr_vec;
typedef struct {
    zwtr_vec incident, normal;
    double n1, n2;
} zwtr_interface;
typedef struct {
    zwtr_vec reflected, transmitted;
    double R, T;
    bool tir;
} zwtr_ray;

typedef struct { double sigma_t, depth, radiance; } zwtr_band;
typedef struct { double transmission, scatter; } zwtr_light;
extern const double zwtr_pool_rgb[3];

typedef struct {
    double x, y, time, period, amplitude, depth;
} zwtr_pool;
typedef struct {
    zwtr_vec normal;
    double intensity, foam;
} zwtr_sample;

// Inputs and outputs must be disjoint. Failure leaves outputs untouched.
// Incident points toward the interface, normal toward the incident medium.
bool zwtr_refract(const zwtr_interface *in, zwtr_ray *out);
bool zwtr_absorb(const zwtr_band *in, zwtr_light *out);
// Receiver coordinates in metres. Normal and foam at the ray origin.
bool zwtr_caustic(const zwtr_pool *in, zwtr_sample *out);
// Binary64 regression fingerprint of a sample, zero on invalid input.
uint64_t zwtr_digest(const zwtr_sample *sample);

#endif
