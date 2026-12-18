/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTC_INTERNAL_H
#define ZTC_INTERNAL_H

#include "zterrainclip/zterrainclip.h"
#include <math.h>

bool ztc_ready(const struct zterrainclip *clip);
size_t ztc_slot(unsigned n, int64_t x, int64_t z);
bool ztc_overlap(const void *a, size_t a_size, const void *b, size_t b_size);
bool ztc_output(const struct zterrainclip *clip, const void *out, size_t size);
struct zcontract_vec3d ztc_normal(double x, double y, double z);
struct zterrainclip_surface ztc_morph(const struct zterrainclip *clip, unsigned level,
                                     unsigned x, unsigned z);

static inline double ztc_relative(int64_t grid, double spacing, double camera)
{
    return fma((double)grid, spacing, -camera);
}

#endif
