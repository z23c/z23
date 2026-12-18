/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCAM_INTERNAL_H
#define ZCAM_INTERNAL_H
#include "zcamera/zcamera.h"
#include <float.h>
#include <math.h>

static inline bool zcam_finite(struct zcam_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static inline bool zcam_positive(double x)
{
    return x > 0 && isfinite(x);
}

static inline bool zcam_fov(double x)
{
    return x > 0 && x < 3.14159265358979323846;
}
#endif
