/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZIMPOSTOR_INTERNAL_H
#define ZIMPOSTOR_INTERNAL_H

#include "zimpostor/zimpostor.h"
#include <math.h>

typedef struct zcontract_vec3d zimp_vec;
typedef struct { zimp_vec right, up, forward; } zimp_basis;

static inline double zimp_dot(zimp_vec a, zimp_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline zimp_vec zimp_add_scaled(zimp_vec a, zimp_vec b, double k)
{
    return (zimp_vec){a.x + b.x*k, a.y + b.y*k, a.z + b.z*k};
}

static inline bool zimp_finite(zimp_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static inline double zimp_clamp(double x, double lo, double hi)
{
    return fmin(fmax(x, lo), hi);
}

bool zimp_unit(zimp_vec v, zimp_vec *out);
bool zimp_overlap(const void *a, size_t as, const void *b, size_t bs);
zimp_basis zimp_basis_from_dir(zimp_vec dir);
zimp_basis zimp_frame_basis(zimp_grid grid, unsigned frame);
size_t zimp_texel_count(zimp_atlas_layout layout);

#endif
