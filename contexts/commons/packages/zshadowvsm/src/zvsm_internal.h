// SPDX-License-Identifier: Apache-2.0
#ifndef ZVSM_INTERNAL_H
#define ZVSM_INTERNAL_H
#include <zshadowvsm/zshadowvsm.h>
#include <math.h>

static bool unit(zvsm_vec v, zvsm_vec *out)
{
    if (!isfinite(v.x) || !isfinite(v.y) || !isfinite(v.z))
        return false;
    double m = fmax(fabs(v.x), fmax(fabs(v.y), fabs(v.z)));
    if (!m)
        return false;
    v = (zvsm_vec){v.x / m, v.y / m, v.z / m};
    double n = sqrt(v.x * v.x + v.y * v.y + v.z * v.z);
    *out = (zvsm_vec){v.x / n, v.y / n, v.z / n};
    return true;
}
#endif
