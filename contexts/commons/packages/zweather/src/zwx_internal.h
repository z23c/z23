// SPDX-License-Identifier: Apache-2.0
#ifndef ZWX_INTERNAL_H
#define ZWX_INTERNAL_H
#include "zweather/zweather.h"
#include <math.h>
#include <stddef.h>

static inline bool zwx_range(double x, double lo, double hi)
{
    return x >= lo && x <= hi;
}

static inline double zwx_unit(double x)
{
    return fmin(1.0, fmax(0.0, x));
}

static inline double zwx_smooth(double t)
{
    return t * t * (3.0 - 2.0 * t);
}

bool zwx_valid(const zwx_conditions *c);
#endif
