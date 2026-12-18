/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCP_INTERNAL_H
#define ZCP_INTERNAL_H

#include "zcarpaint/zcarpaint.h"

static inline bool zcp_unit(double x)
{
    return x >= 0 && x <= 1;
}

uint64_t zcp_hash(uint64_t key);
bool zcp_normalize(zcarpaint_vec *direction);
zcarpaint_vec zcp_slope_normal(double x, double y);
bool zcp_valid_depth(zcarpaint_rgb sigma, double thickness);
zcarpaint_rgb zcp_layers(const zcp_material *paint, const zcp_surface *surface,
                         const zcp_flake *flake);

#endif
