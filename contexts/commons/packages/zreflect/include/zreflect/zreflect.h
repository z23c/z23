// SPDX-License-Identifier: Apache-2.0
#ifndef ZREFLECT_H
#define ZREFLECT_H

#include <stddef.h>
#include <stdint.h>
// Outputs must be disjoint from input buffers. Capacities count elements.

typedef struct { double x, y, z; } zref_vec;
typedef struct { double scale, bias; } zref_pair;
typedef struct { double m[4][4]; } zref_matrix;
typedef struct { zref_vec n; double d; } zref_plane;
typedef struct {
    zref_vec origin, axis[3], min, max, center;
    double fade;
} zref_probe;

// Incident cosine in [0,1]. Conductor indices are relative to the incident medium.
bool zref_dielectric(double cosine, double from, double to, double *out);
bool zref_conductor(double cosine, double eta, double extinction, double *out);
bool zref_metallic(double cosine, double base, double metal, double roughness, double *out);
bool zref_brdf(double cosine, double roughness, unsigned samples, zref_pair *out);
// Row-major, roughness along rows, cosine along columns, both inclusive.
bool zref_lut(size_t width, size_t height, unsigned samples, zref_pair *out, size_t capacity);

// Square octahedral RGB maps, successively halved, packed largest first.
bool zref_prefilter(const zref_vec *input, size_t side, const double *roughness,
                    size_t levels, unsigned samples, zref_vec *output, size_t capacity);

// Local bounds in orthonormal axes. Center, origin, point and ray in world space.
// Returns the unnormalized vector from capture center to the forward exit.
bool zref_project(const zref_probe *probe, zref_vec point, zref_vec ray, zref_vec *out);
bool zref_weights(const zref_probe *probes, size_t count, zref_vec point,
                  double *weights, size_t capacity);

// Row-major matrices acting on column vectors. Plane equation n dot x + d = 0.
bool zref_mirror(zref_plane plane, zref_matrix *out);
// Camera-space plane, positive half retained. Clip depth ranges from -w to w.
// Requires positive clip-space plane z and a retained far corner.
bool zref_oblique(const zref_matrix *projection, zref_plane plane, zref_matrix *out);

// SHA3-256 of exactly length bytes. Output requires 32 disjoint bytes.
bool zref_digest(const void *data, size_t length, uint8_t out[32]);

#endif
