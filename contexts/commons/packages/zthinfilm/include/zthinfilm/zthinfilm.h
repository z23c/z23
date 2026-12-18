/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTHINFILM_H
#define ZTHINFILM_H

#include <complex.h>

typedef struct {
    double ambient, film, base, extinction, thickness_nm;
} zthinfilm_stack;

typedef struct {
    double complex rs, rp, ts, tp;
} zthinfilm_amplitudes;

typedef struct {
    double r, g, b;
} zthinfilm_rgb;

bool zthinfilm_fresnel(double incident, double transmitted, double extinction,
                       double cosine, zthinfilm_amplitudes *out);
bool zthinfilm_airy(const zthinfilm_stack *stack, double wavelength_nm,
                    double cosine, double *out);
bool zthinfilm_reference(const zthinfilm_stack *stack, double cosine, zthinfilm_rgb *out);
bool zthinfilm_fast(const zthinfilm_stack *stack, double cosine, zthinfilm_rgb *out);
bool zthinfilm_ggx(const zthinfilm_stack *stack, double wavelength_nm, double alpha,
                   double nv, double nl, double nh, double vh, double *out);

#endif
