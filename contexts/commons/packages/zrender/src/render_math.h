/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRENDER_MATH_H
#define ZRENDER_MATH_H
#include "zrender/zrender.h"

#include <math.h>
#include <string.h>

static inline int fin(float v)
{
    return isfinite(v);
}

static inline int fin3(const float v[3])
{
    return v && fin(v[0]) && fin(v[1]) && fin(v[2]);
}

static inline int nonneg(float v)
{
    return fin(v) && v >= 0.f;
}

static inline int norm_from(float o[3], double x, double y, double z)
{
    double ax = fabs(x);
    double ay = fabs(y);
    double az = fabs(z);
    double scale = ax;
    double dx, dy, dz, len;
    if (ay > scale)
        scale = ay;
    if (az > scale)
        scale = az;
    if (!(scale > 0.0) || !isfinite(scale))
        return 0;
    dx = x / scale;
    dy = y / scale;
    dz = z / scale;
    len = sqrt(dx * dx + dy * dy + dz * dz);
    if (!(len > 0.0) || !isfinite(len))
        return 0;
    o[0] = (float)(dx / len);
    o[1] = (float)(dy / len);
    o[2] = (float)(dz / len);
    return fin(o[0]) && fin(o[1]) && fin(o[2]);
}
#endif
