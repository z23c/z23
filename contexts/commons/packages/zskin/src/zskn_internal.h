// SPDX-License-Identifier: Apache-2.0
#ifndef ZSKN_INTERNAL_H
#define ZSKN_INTERNAL_H
#include "zskin/zskin.h"
#include <math.h>

#define ZSKN_PI 3.14159265358979323846

static inline bool zskn_unit(double x)
{
    return x >= 0 && x <= 1;
}

static inline double zskn_fresnel(double cosine, double f0)
{
    double t = 1 - cosine;
    return f0 + (1 - f0) * t * t * t * t * t;
}

static inline double zskn_gloss(double cosine, int exponent)
{
    return (exponent + 1) * pow(fmax(0, cosine), exponent) / (2 * ZSKN_PI);
}
#endif
