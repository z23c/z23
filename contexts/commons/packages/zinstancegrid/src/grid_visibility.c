/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Adapted from github.com/nim442/cdmx-eagle, MIT, Copyright (c) 2026 nim442
 * 94d5096d864e3847968b1efdf0bc9f74d928d27a, src/native/visibility-pages.js */
#include <zinstancegrid/zinstancegrid.h>
#include <math.h>
#include <stdlib.h>

static uint32_t spread(float value, unsigned stride)
{
    float cell = floorf(value / 16) + 256;
    uint32_t n = (uint32_t)fminf(511, fmaxf(0, cell)), result = 0;
    for (unsigned bit = 0; bit < 9; ++bit)
        result |= ((n >> bit) & 1u) << (stride * bit);
    return result;
}

uint32_t zigrid_morton(zins_sphere s, bool xyz)
{
    if (xyz)
        return spread(s.x, 3) | spread(s.y, 3) << 1 | spread(s.z, 3) << 2;
    return spread(s.x, 2) | spread(s.z, 2) << 1;
}

static uint32_t reach(zins_bound b)
{
    if (b.sphere.radius > 34)
        return 5;
    float d = b.far_distance;
    return (d > 36) + (d > 92) + (d > 187) + (d > 467);
}

static int compare_key(const void *a, const void *b)
{
    uint64_t left = *(const uint64_t *)a, right = *(const uint64_t *)b;
    return (left > right) - (left < right);
}

static float middle(float a, float b)
{
    return (float)(((double)a + b) * 0.5);
}

static bool enclose(const zins_bound *bounds, const uint32_t *ids, uint32_t n, zins_hull *h)
{
    zins_sphere lo = bounds[*ids].sphere, hi = lo;
    *h = (zins_hull){.near_distance = bounds[*ids].near_distance};
    for (uint32_t i = 0; i < n; ++i) {
        zins_bound b = bounds[ids[i]];
        zins_sphere s = b.sphere;
        lo.x = fminf(lo.x, s.x);
        lo.y = fminf(lo.y, s.y);
        lo.z = fminf(lo.z, s.z);
        hi.x = fmaxf(hi.x, s.x);
        hi.y = fmaxf(hi.y, s.y);
        hi.z = fmaxf(hi.z, s.z);
        h->near_distance = fminf(h->near_distance, b.near_distance);
        h->far_distance = fmaxf(h->far_distance, b.far_distance);
        h->max_radius = fmaxf(h->max_radius, s.radius);
        h->mask |= b.mask;
    }
    zins_sphere c = {middle(lo.x, hi.x), middle(lo.y, hi.y), middle(lo.z, hi.z), 0};
    double squared = 0;
    for (uint32_t i = 0; i < n; ++i) {
        zins_sphere s = bounds[ids[i]].sphere;
        double x = (double)s.x-c.x, y = (double)s.y-c.y, z = (double)s.z-c.z;
        squared = fmax(squared, x*x + y*y + z*z);
    }
    c.radius = nextafterf((float)(sqrt(squared) + 0.064), INFINITY);
    h->centers = c;
    return isfinite(c.radius);
}

bool zigrid_visibility_pages(const zins_bound *bounds, uint32_t fixed, uint32_t group,
                             bool xyz, uint64_t *scratch, uint32_t *order, zins_hull *pages)
{
    if (!group || !fixed || !bounds || !scratch || !order || !pages)
        return false;
    for (uint32_t i = 0; i < fixed; ++i) {
        if (!zins_bound_valid(bounds[i]))
            return false;
        uint32_t key = reach(bounds[i]) << 27 | zigrid_morton(bounds[i].sphere, xyz);
        scratch[i] = (uint64_t)key << 32 | i;
    }
    qsort(scratch, fixed, sizeof *scratch, compare_key);
    for (uint32_t i = 0; i < fixed; ++i)
        order[i] = (uint32_t)scratch[i];
    for (uint32_t i = 0; i < fixed;) {
        uint32_t n = fixed-i < group ? fixed-i : group;
        if (!enclose(bounds, order+i, n, pages++))
            return false;
        i += n;
    }
    return true;
}
