/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBIO_INTERNAL_H
#define ZBIO_INTERNAL_H
#include "zbiome/zbiome.h"
#include <math.h>

static inline bool valid_point(struct zbio_point p)
{
    return fabs(p.x) <= 1e9 && fabs(p.z) <= 1e9;
}

static inline double ramp(double lo, double hi, double x)
{
    double t = fmax(0, fmin(1, (x - lo) / (hi - lo)));
    return t * t * (3 - 2 * t);
}
#endif
