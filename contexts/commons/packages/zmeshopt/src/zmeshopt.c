/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmeshopt/zmeshopt.h"
#include "zmeshopt_internal.h"

int zmeshopt_overlap(const void *a, size_t a_n, const void *b, size_t b_n)
{
    uintptr_t au;
    uintptr_t bu;
    if (a == 0 || b == 0 || a_n == 0 || b_n == 0)
        return 0;
    au = (uintptr_t)a;
    bu = (uintptr_t)b;
    if (a_n > UINTPTR_MAX - au)
        return 1;
    if (b_n > UINTPTR_MAX - bu)
        return 1;
    if (au < bu + b_n && bu < au + a_n)
        return 1;
    return 0;
}

int zmeshopt_span(uint32_t count, size_t elem, size_t *out)
{
    if (out == 0)
        return ZMESHOPT_ERR_NULL;
    if (elem != 0 && (size_t)count > SIZE_MAX / elem)
        return ZMESHOPT_ERR_RANGE;
    *out = (size_t)count * elem;
    return ZMESHOPT_OK;
}

int zmeshopt_check_indices(const uint32_t *indices, uint32_t index_count,
                           uint32_t vertex_count)
{
    uint32_t i;
    if ((index_count % 3u) != 0u)
        return ZMESHOPT_ERR_COUNT;
    if (index_count == 0u)
        return ZMESHOPT_OK;
    if (indices == 0)
        return ZMESHOPT_ERR_NULL;
    for (i = 0; i < index_count; ++i) {
        if (indices[i] >= vertex_count)
            return ZMESHOPT_ERR_RANGE;
    }
    return ZMESHOPT_OK;
}

uint64_t zmeshopt_isqrt_u64(uint64_t x)
{
    uint64_t res = 0;
    uint64_t bit = 1ull << 62;
    while (bit > x)
        bit >>= 2;
    while (bit != 0ull) {
        if (x >= res + bit) {
            x -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    return res;
}
