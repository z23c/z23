/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZES_EYE_INTERNAL_H
#define ZES_EYE_INTERNAL_H

#include "zeyeshade/zeyeshade.h"
#include <math.h>

#define ZES_PI 3.14159265358979323846

static inline double zes_dot(zrc_vec3 a, zrc_vec3 b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline zrc_vec3 zes_cross(zrc_vec3 a, zrc_vec3 b)
{
    return (zrc_vec3){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static inline zrc_vec3 zes_scale(zrc_vec3 a, double k)
{
    return (zrc_vec3){k*a.x, k*a.y, k*a.z};
}

static inline zrc_vec3 zes_add(zrc_vec3 a, zrc_vec3 b)
{
    return (zrc_vec3){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline zrc_vec3 zes_unit(zrc_vec3 a)
{
    double length = hypot(hypot(a.x, a.y), a.z);
    return (zrc_vec3){a.x/length, a.y/length, a.z/length};
}

static inline double zes_clamp01(double x)
{
    return fmin(1.0, fmax(0.0, x));
}

static inline double zes_mix(double a, double b, double t)
{
    return a + (b-a)*t;
}

static inline double zes_smooth(double a, double b, double x)
{
    double t = zes_clamp01((x-a)/(b-a));
    return t*t*(3.0-2.0*t);
}

typedef struct {
    zrc_vec3 normal;
    double x, y, coverage, fresnel, specular, iris_light, caustic;
    bool iris_hit;
} zes_optics;

bool zes_material_valid(const zes_material *m);
bool zes_sample_valid(const zes_sample *s);
double zes_sag(double r, double curvature);
zes_optics zes_trace(const zes_material *m, const zes_sample *s);
double zes_fresnel(double cosine, double ior);
double zes_specular(zrc_vec3 normal, zrc_vec3 view, zrc_vec3 light,
                    double ior, double roughness);

#endif
