// SPDX-License-Identifier: Apache-2.0
#include "ztl_internal.h"
#include <string.h>

bool ztl_separate(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return a && b && n <= UINTPTR_MAX - x && m <= UINTPTR_MAX - y &&
           (x + n <= y || y + m <= x);
}

bool ztl_valid(const ztl_grid *g)
{
    if (!g || g->cells < 2 || g->cells > 1048576 ||
        (g->cells & (g->cells - 1)) || !(g->spacing >= 1e-9 && g->spacing <= 1e9))
        return false;
    size_t side = g->cells + 1;
    return side <= SIZE_MAX / sizeof(double) / side && g->count == side * side &&
           ztl_separate(g, sizeof *g, g->height, g->count * sizeof(double));
}

bool ztl_output(const ztl_grid *g, const void *p, size_t n)
{
    return ztl_separate(g, sizeof *g, p, n) &&
           ztl_separate(g->height, g->count * sizeof(double), p, n);
}

// Stable binary64 fingerprint, independent of byte order and struct padding.
static uint64_t mix(uint64_t state, double value)
{
    uint64_t bits;
    static_assert(sizeof bits == sizeof value);
    memcpy(&bits, &value, sizeof bits);
    return (state ^ bits) * UINT64_C(1099511628211);
}

uint64_t ztl_digest(const ztl_grid *g)
{
    if (!ztl_valid(g)) return 0;
    uint64_t h = mix(UINT64_C(14695981039346656037) ^ g->cells, g->spacing);
    for (size_t i = 0; i < g->count; ++i) {
        if (!isfinite(g->height[i])) return 0;
        h = mix(h, g->height[i]);
    }
    return h ? h : 1;
}
