/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPT_INTERNAL_H
#define ZPT_INTERNAL_H
#include "zplaytest/zplaytest.h"
#include <math.h>

static bool zpt_finite(struct zpt_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static double zpt_distance2(struct zpt_vec a, struct zpt_vec b)
{
    double x = (double)a.x - b.x, y = (double)a.y - b.y, z = (double)a.z - b.z;
    return x * x + y * y + z * z;
}

uint32_t zpt_watch(const struct zpt_sample *s, const struct zpt_limits *limits,
                   struct zpt_run *run);
#endif
