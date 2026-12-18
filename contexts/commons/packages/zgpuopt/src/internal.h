/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGO_INTERNAL_H
#define ZGO_INTERNAL_H

#include <zgpuopt/zgpuopt.h>

enum { ZGO_SCALE_UNITS = 1024, ZGO_RECOVERY_FRAMES = 12 };

#define ZGO_MAX_TIME_NS (UINT64_C(1000) * UINT32_MAX)

/* Compare only addresses of bytes inside each object. */
static inline bool zgo_disjoint(const void *first, size_t first_size,
                               const void *second, size_t second_size)
{
    if (!first || !second)
        return false;

    const unsigned char *a = first, *b = second;
    for (size_t i = 0; i < first_size; ++i)
        if (a + i == b)
            return false;
    for (size_t i = 0; i < second_size; ++i)
        if (b + i == a)
            return false;
    return true;
}

bool zgo_governor_valid(const struct zgo_governor *governor);

#endif
