/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZOCEAN_H
#define ZOCEAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { double re, im; } zoc_complex;
typedef struct { double x, y, z; } zoc_vec3;

/* Row-major square grids. Forward has negative sign, inverse divides by n per axis. */
bool zoc_fft1d(zoc_complex *a, size_t n, bool inverse);
bool zoc_fft2d(zoc_complex *a, size_t n, bool inverse);

typedef struct {
    double length, wind_x, wind_z, amplitude, damping, lambda;
    uint32_t seed;
} zoc_ocean;

typedef struct {
    double height, dx, dz; /* Horizontal offsets already include lambda. */
    zoc_vec3 normal;
    double jacobian, foam;
} zoc_surface;

double zoc_dispersion(double k);
/* Provide n*n surface cells and 2*n*n non-overlapping scratch elements. */
bool zoc_ocean_build(const zoc_ocean *o, size_t n, double seconds,
                     zoc_surface *grid, zoc_complex *scratch);
bool zoc_ocean_sample(const zoc_surface *grid, size_t n, double length,
                      double x, double z, zoc_surface *out);
/* Non-cryptographic regression checksum of count cells, excluding padding. */
uint64_t zoc_digest(const zoc_surface *grid, size_t count);

typedef struct {
    double base, top, period, coverage, cumulus;
    double extinction, haze;
    zoc_vec3 sun;
    uint32_t seed;
} zoc_cloud;

typedef struct { double radiance, transmittance; } zoc_light;

double zoc_phase(double cosine);
double zoc_cloud_density(const zoc_cloud *cloud, zoc_vec3 position);
bool zoc_cloud_march(const zoc_cloud *cloud, zoc_vec3 origin, zoc_vec3 direction,
                     double distance, size_t steps, zoc_light *out);
#endif
