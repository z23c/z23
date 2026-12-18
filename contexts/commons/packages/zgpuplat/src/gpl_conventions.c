// SPDX-License-Identifier: Apache-2.0
#include "zgpl_internal.h"
#include <math.h>

const zgpl_profile *zgpl_backend(zgpl_api api)
{
    static const zgpl_profile profiles[ZGPL_API_COUNT] = {
        [ZGPL_API_YDOWN_Z01] = {true, true, true, 256, 32, 128, 8, 3},
        [ZGPL_API_YUP_Z01_A256] = {false, true, true, 256, 16, 256, 8, 2},
        [ZGPL_API_YUP_Z01_A64] = {false, true, true, 64, 24, 128, 4, 2},
        [ZGPL_API_CPU_REF] = {false, false, false, 16, 64, 256, 8, 3}
    };
    return (unsigned)api < ZGPL_API_COUNT ? &profiles[api] : NULL;
}

bool zgpl_adapt(zgpl_api api, const zgpl_matrix *canonical, zgpl_matrix *native)
{
    const zgpl_profile *p = zgpl_backend(api);
    if (!p || !canonical || !native ||
        !disjoint(canonical, sizeof *canonical, native, sizeof *native))
        return false;
    zgpl_matrix result = *canonical;
    for (unsigned j = 0; j < 4; ++j) {
        if (p->ndc_y_flip)
            result.m[1][j] = -result.m[1][j];
        if (!p->depth_zero_to_one)
            result.m[2][j] = 2 * result.m[2][j] - result.m[3][j];
        for (unsigned i = 0; i < 4; ++i)
            if (!isfinite(result.m[i][j]))
                return false;
    }
    *native = result;
    return true;
}

static double transform(const double row[4], const zgpl_point *v)
{
    return row[0]*v->x + row[1]*v->y + row[2]*v->z + row[3];
}

static double viewport_y(const zgpl_profile *p, double y)
{
    // A positive-height flipped viewport maps increasing NDC y down.
    double v = (1 + (p->origin_top_left && !p->ndc_y_flip ? -y : y)) * .5;
    return p->origin_top_left ? v : 1 - v;
}

bool zgpl_project(zgpl_api api, const zgpl_matrix *native, const zgpl_point *world,
                  uint32_t width, uint32_t height, zgpl_point *pixel)
{
    const zgpl_profile *p = zgpl_backend(api);
    if (!p || !native || !world || !pixel || !width || !height)
        return false;
    if (!disjoint(pixel, sizeof *pixel, world, sizeof *world) ||
        !disjoint(pixel, sizeof *pixel, native, sizeof *native))
        return false;
    double w = transform(native->m[3], world);
    if (!isfinite(w) || w <= 0)
        return false;
    double x = transform(native->m[0], world) / w;
    double y = transform(native->m[1], world) / w;
    double z = transform(native->m[2], world) / w;
    double v = viewport_y(p, y);
    zgpl_point out = {(1 + x)*.5*width, v*height, p->depth_zero_to_one ? z : (1 + z)*.5};
    if (!isfinite(out.x) || !isfinite(out.y) || !isfinite(out.z))
        return false;
    *pixel = out;
    return true;
}
