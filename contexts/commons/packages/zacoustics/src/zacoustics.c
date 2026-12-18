/* SPDX-License-Identifier: Apache-2.0 */
#include "zaco_internal.h"
#include <float.h>
#include <string.h>

bool zaco_disjoint(const void *a, size_t n, const void *b, size_t m)
{
    if (!a || !b) return false;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x < y ? y - x >= n : x - y >= m;
}

bool zaco_valid_point(zaco_point p)
{
    return fabs(p.x) <= 1e6 && fabs(p.y) <= 1e6 && fabs(p.z) <= 1e6;
}

double zaco_distance(zaco_point a, zaco_point b)
{
    return hypot(hypot(a.x - b.x, a.y - b.y), a.z - b.z);
}

bool zaco_valid_room(const zaco_room *r)
{
    if (!r || !zaco_valid_point(r->size) || r->size.x < 1e-6 ||
        r->size.y < 1e-6 || r->size.z < 1e-6) return false;
    for (size_t i = 0; i < ZACO_BANDS; ++i) {
        double m = r->air_per_m.band[i];
        if (!isfinite(m) || m < 0) return false;
        for (size_t j = 0; j < ZACO_FACES; ++j) {
            double a = r->face[j].band[i];
            if (!(a >= 0 && a < 1)) return false;
        }
    }
    return true;
}

bool zaco_digest(const double *values, size_t count, uint64_t *out)
{
    static_assert(sizeof(double) == 8 && DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024);
    if (!count || count > SIZE_MAX / sizeof(double) ||
        !zaco_disjoint(values, count * sizeof(double), out, sizeof *out)) return false;
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count; ++i) {
        if (!isfinite(values[i])) return false;
        uint64_t bits;
        memcpy(&bits, values + i, sizeof bits);
        for (unsigned j = 0; j < 8; ++j) {
            h ^= bits & 255u;
            h *= UINT64_C(1099511628211);
            bits >>= 8;
        }
    }
    *out = h;
    return true;
}
