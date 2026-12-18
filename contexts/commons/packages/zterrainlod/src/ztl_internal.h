// SPDX-License-Identifier: Apache-2.0
#ifndef ZTL_INTERNAL_H
#define ZTL_INTERNAL_H
#include <zterrainlod/zterrainlod.h>
#include <math.h>

bool ztl_valid(const ztl_grid *g);
bool ztl_camera(const ztl_grid *g, const ztl_view *v);
bool ztl_separate(const void *a, size_t n, const void *b, size_t m);
bool ztl_output(const ztl_grid *g, const void *p, size_t n);
double ztl_radius(const ztl_grid *g, const ztl_view *v, unsigned lod);
static inline double ztl_at(const ztl_grid *g, unsigned x, unsigned z)
{
    return g->height[(size_t)z * (g->cells + 1) + x];
}
#endif
