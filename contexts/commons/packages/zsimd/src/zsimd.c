// SPDX-License-Identifier: Apache-2.0
#include "zsimd_internal.h"

bool zs_valid(zsimd_mode mode, size_t n, const zs_span spans[], size_t total, size_t writes)
{
    if (mode != ZSIMD_AUTO && mode != ZSIMD_FORCE_SCALAR) return false;
    if (!n || n > SIZE_MAX / sizeof(float) || n > SIZE_MAX / sizeof(uint32_t)) return false;
    for (size_t i = 0; i < total; ++i) {
        uintptr_t start = (uintptr_t)spans[i].ptr;
        if (!start || spans[i].bytes > UINTPTR_MAX - start) return false;
        for (size_t j = 0; j < i && j < writes; ++j) {
            uintptr_t other = (uintptr_t)spans[j].ptr;
            if (start < other + spans[j].bytes && other < start + spans[i].bytes)
                return false;
        }
    }
    return true;
}

bool zs_finite(const float row[4])
{
    for (unsigned j = 0; j < 4; ++j)
        if (!isfinite(row[j])) return false;
    return true;
}

bool zs_matrix(const zsimd_matrix *m)
{
    for (unsigned j = 0; j < 4; ++j)
        if (!zs_finite(m->row[j])) return false;
    return true;
}
