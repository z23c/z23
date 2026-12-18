/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWS_INTERNAL_H
#define ZWS_INTERNAL_H

#include "zwetsurface/zwetsurface.h"

#include <math.h>

static inline bool zws_fraction(double x)
{
    return x >= 0 && x <= 1;
}

static inline bool zws_nonnegative(double x)
{
    return isfinite(x) && x >= 0;
}

bool zws_unit_vector(zrc_vec3 v, zrc_vec3 *out);
bool zws_state_valid(const zws_state *state);
bool zws_ripple_valid(const zws_ripple *ripple);
bool zws_pool_capacity(const zws_surface *surface, double *capacity_mm);
zrc_vec3 zws_ripple_plane(const zws_ripple *ripple, double exposed_rain);

#endif
