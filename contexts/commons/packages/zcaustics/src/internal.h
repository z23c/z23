/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZC_INTERNAL_H
#define ZC_INTERNAL_H
#include "zcaustics/zcaustics.h"
#include <math.h>
#include <stdint.h>

static inline bool overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}

static inline bool within(double x, double lo, double hi)
{
    return x >= lo && x <= hi;
}
#endif
