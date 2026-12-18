// SPDX-License-Identifier: Apache-2.0
#ifndef ZFRX_INTERNAL_H
#define ZFRX_INTERNAL_H
#include "zfroxel/zfroxel.h"
#include <math.h>

static inline bool positive_or_zero(double x) { return isfinite(x) && x >= 0; }
static inline bool unit(double x) { return positive_or_zero(x) && x <= 1; }
static inline bool finite_vec(zfrx_vec v) { return isfinite(v.x) && isfinite(v.y) && isfinite(v.z); }
static inline bool rgb(zfrx_vec v) { return finite_vec(v) && v.x >= 0 && v.y >= 0 && v.z >= 0; }
static inline bool valid_cell(zfrx_cell c) { return rgb(c.source) && positive_or_zero(c.extinction); }
static inline zfrx_vec scale(zfrx_vec a, double s)
{
    return (zfrx_vec){a.x*s, a.y*s, a.z*s};
}
static inline zfrx_vec add(zfrx_vec a, zfrx_vec b)
{
    return (zfrx_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}
static inline bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return n && m && (x <= y ? y-x < n : x-y < m);
}
double zfrx_effective_length(double extinction, double ds);
bool zfrx_layout(zfrx_grid grid, size_t count);
#endif
