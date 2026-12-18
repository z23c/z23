// SPDX-License-Identifier: Apache-2.0
#ifndef ZWTR_INTERNAL_H
#define ZWTR_INTERNAL_H

#include "zwater/zwater.h"
#include <math.h>
#include <stddef.h>

static inline bool zwtr_disjoint(const void *in, size_t n, const void *out, size_t m)
{
    uintptr_t a = (uintptr_t)in, b = (uintptr_t)out;
    return in && out && (a <= b ? b - a >= n : a - b >= m);
}

static inline bool zwtr_nonnegative(double x)
{
    return isfinite(x) && x >= 0;
}

#endif
