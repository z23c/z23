// SPDX-License-Identifier: Apache-2.0
#ifndef ZGPL_INTERNAL_H
#define ZGPL_INTERNAL_H
#include "zgpuplat/zgpuplat.h"
#include <stddef.h>

static inline bool disjoint(const void *a, size_t n, const void *b, size_t m)
{
    const unsigned char *x = a, *y = b;
    for (size_t i = 0; i < n; ++i)
        if (x + i == y)
            return false;
    for (size_t i = 0; i < m; ++i)
        if (y + i == x)
            return false;
    return true;
}

bool zgpl_valid_quality(const zgpl_quality *q);
#endif
