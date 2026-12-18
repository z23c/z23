// SPDX-License-Identifier: Apache-2.0
#ifndef ZOPT_INTERNAL_H
#define ZOPT_INTERNAL_H

#include "zoptics/zoptics.h"
#include <float.h>
#include <math.h>

static inline bool positive(double value)
{
    return isfinite(value) && value > 0;
}

static inline bool nonnegative(double value)
{
    return isfinite(value) && value >= 0;
}

static inline bool valid_rgb(zopt_rgb p)
{
    return nonnegative(p.v[0]) && nonnegative(p.v[1]) && nonnegative(p.v[2]);
}

static inline double luminance(zopt_rgb p)
{
    return 0.2126 * p.v[0] + 0.7152 * p.v[1] + 0.0722 * p.v[2];
}

#endif
