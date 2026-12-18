/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVOLCLOUD_H
#define ZVOLCLOUD_H

#include <stdint.h>

typedef struct { double x, y, z; } zvc_vec;
typedef enum { ZVC_STRATUS, ZVC_CUMULUS, ZVC_CUMULONIMBUS, ZVC_UNIFORM } zvc_shape;
typedef struct {
    zvc_shape shape;
    uint32_t seed;
    double density, extinction;
} zvc_field;

typedef struct {
    zvc_vec origin, view, sun;
    double length, shadow_length, flux;
    unsigned steps, shadow_steps;
} zvc_ray;

typedef struct {
    double transmittance, scatter;
    double rgb[3];
} zvc_result;

double zvc_density(zvc_field field, zvc_vec position);
double zvc_phase(double cosine);
double zvc_shadow(zvc_field field, zvc_vec position, zvc_vec sun,
                  double length, unsigned steps);
bool zvc_march(zvc_field field, zvc_ray ray, zvc_result *result);
unsigned zvolcloud_value(unsigned x);

#endif
