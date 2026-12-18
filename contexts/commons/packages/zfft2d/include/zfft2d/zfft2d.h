/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFFT2D_H
#define ZFFT2D_H

#include <stddef.h>
#include <stdint.h>

#define ZFFT2D_MAX 4096

typedef struct { double re, im; } zfft2d_complex;
typedef struct { double patch, gravity, wind_x, wind_z, amplitude; } zfft2d_sea;
typedef struct {
    double height, dx, dz, slope_x, slope_z;
    double dxx, dxz, dzz, jacobian, foam;
    double nx, ny, nz;
} zfft2d_sample;

/* Every array has at least cap elements. Square grids use x + n*z.
   Distinct arguments must occupy disjoint storage. */
bool zfft2d_fft(zfft2d_complex *a, size_t cap, size_t n, bool inverse);
bool zfft2d_fft2(zfft2d_complex *a, size_t cap, size_t n, bool inverse);
/* Both arguments are consumed. The circular convolution replaces a. */
bool zfft2d_convolve(zfft2d_complex *a, zfft2d_complex *b, size_t cap, size_t n);
bool zfft2d_phillips(zfft2d_complex *h0, size_t cap, size_t n,
                     zfft2d_sea sea, uint64_t seed);
bool zfft2d_evolve(const zfft2d_complex *h0, zfft2d_complex *h, size_t cap,
                   size_t n, double patch, double gravity, double time);
bool zfft2d_surface(const zfft2d_complex *h, zfft2d_complex *work,
                    zfft2d_sample *out, size_t cap, size_t n, double patch, double chop);
bool zfft2d_digest(const zfft2d_sample *out, size_t cap, size_t n, uint64_t *digest);
#endif
