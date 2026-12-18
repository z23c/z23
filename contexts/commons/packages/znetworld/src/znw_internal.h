// SPDX-License-Identifier: Apache-2.0
#ifndef ZNW_INTERNAL_H
#define ZNW_INTERNAL_H
#include "znetworld/znetworld.h"
#include <string.h>

static inline bool znw_overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}

void znw_sha3(const void *bytes, size_t length, znw_root *out);
#endif
