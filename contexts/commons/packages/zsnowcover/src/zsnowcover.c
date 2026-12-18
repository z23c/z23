/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsc_internal.h"

#include <math.h>

zsc_config zsc_defaults(void)
{
    return (zsc_config){.max_repose_deg = 52.0, .full_cover_depth_m = 0.04};
}

static bool finite_pack(const zsc_state *s)
{
    return isfinite(s->depth_m) && isfinite(s->density_kg_m3) &&
           isfinite(s->albedo) && isfinite(s->cover) &&
           isfinite(s->melt_rate_mps) && isfinite(s->runoff_mmps);
}

static bool pack_in_range(const zsc_state *s)
{
    if (s->depth_m < 0.0 || s->cover < 0.0 || s->cover > 1.0 ||
        s->melt_rate_mps < 0.0 || s->runoff_mmps < 0.0)
        return false;
    double min_density = s->depth_m > 0.0 ? ZSC_FRESH_DENSITY : 0.0;
    double min_albedo = s->depth_m > 0.0 ? ZSC_WET_ALBEDO : 0.0;
    return s->density_kg_m3 >= min_density && s->density_kg_m3 <= ZSC_WET_DENSITY &&
           s->albedo >= min_albedo && s->albedo <= ZSC_FRESH_ALBEDO;
}

enum zcontract_err zsc_validate(const zsc_state *s, const zsc_config *c)
{
    if (!s || !c || !finite_pack(s) || !isfinite(c->max_repose_deg) ||
        !isfinite(c->full_cover_depth_m))
        return ZCONTRACT_INVALID_ARG;
    if (!pack_in_range(s) || c->max_repose_deg <= 0.0 || c->max_repose_deg > 90.0 ||
        c->full_cover_depth_m <= 0.0)
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

bool zsc_unit(zrc_vec3 v, zrc_vec3 *out)
{
    if (!isfinite(v.x) || !isfinite(v.y) || !isfinite(v.z))
        return false;
    double scale = fmax(fabs(v.x), fmax(fabs(v.y), fabs(v.z)));
    if (scale == 0.0)
        return false;
    v = (zrc_vec3){v.x / scale, v.y / scale, v.z / scale};
    double length = sqrt(v.x * v.x + v.y * v.y + v.z * v.z);
    *out = (zrc_vec3){v.x / length, v.y / length, v.z / length};
    return true;
}

double zsc_cover(double depth_m, double full_cover_depth_m)
{
    return depth_m >= full_cover_depth_m ? 1.0 : depth_m / full_cover_depth_m;
}

double zsc_mix(double a, double b, double t)
{
    return (1.0 - t) * a + t * b;
}
