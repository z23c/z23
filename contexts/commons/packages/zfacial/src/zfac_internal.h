// SPDX-License-Identifier: Apache-2.0
#ifndef ZFAC_INTERNAL_H
#define ZFAC_INTERNAL_H
#include "zfacial/zfacial.h"
#include <math.h>

static inline double zfac_limit(double x, double bound)
{
    return fmax(-bound, fmin(bound, x));
}

// Exact constant-target solution of x'' + 2 k x' + k² (x - goal) = 0.
static inline void zfac_damp(double *x, double *v, double goal, double k, double dt)
{
    double offset = *x - goal;
    double step = (*v + k * offset) * dt;
    double decay = exp(-k * dt);
    *x = goal + (offset + step) * decay;
    *v = (*v - k * step) * decay;
}
#endif
