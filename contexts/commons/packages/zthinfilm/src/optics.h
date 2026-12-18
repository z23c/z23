/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTHINFILM_OPTICS_H
#define ZTHINFILM_OPTICS_H
#include "zthinfilm/zthinfilm.h"
#include <stddef.h>

typedef struct {
    double a, b2, scale;
    double complex c;
} ztf_channel;

typedef struct {
    ztf_channel s, p;
    double phase_nm;
} ztf_ray;

bool ztf_prepare(const zthinfilm_stack *stack, double cosine, const void *out,
                 size_t size, ztf_ray *ray);
double ztf_sample(const ztf_ray *ray, double wavelength);
zthinfilm_rgb ztf_convert(double x, double y, double z);
#endif
