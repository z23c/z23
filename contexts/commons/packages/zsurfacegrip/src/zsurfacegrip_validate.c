/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsurfacegrip_internal.h"

#include <math.h>

static bool unit_interval(double v)
{
    return isfinite(v) && v >= 0.0 && v <= 1.0;
}

static bool nonnegative(double v)
{
    return isfinite(v) && v >= 0.0;
}

bool zsg_request_ok(const struct zsg_request *r)
{
    if ((unsigned)r->surface >= ZSG_SURFACE_COUNT)
        return false;
    if ((unsigned)r->tire_compound >= ZSG_COMPOUND_COUNT)
        return false;
    if (!unit_interval(r->tread_depth))
        return false;
    if (!unit_interval(r->weather_state.wetness))
        return false;
    if (!unit_interval(r->weather_state.snow_cover))
        return false;
    if (!nonnegative(r->normal_load_n))
        return false;
    if (!nonnegative(r->speed_mps))
        return false;
    if (!nonnegative(r->water_depth_mm))
        return false;
    if (!isfinite(r->tire_temp_c))
        return false;
    if (!isfinite(r->weather_state.ambient_c))
        return false;
    return true;
}

static bool grip_bounds(const struct zsg_grip *g)
{
    return g->mu_long > 0.0 && g->mu_long <= 2.5 &&
           g->mu_lat > 0.0 && g->mu_lat <= 2.5 &&
           g->hydroplane_ratio >= 0.0 && g->hydroplane_ratio <= 1.0 &&
           g->rolling_drag_n >= 0.0;
}

bool zsg_grip_sane(const struct zsg_grip *g)
{
    if (!isfinite(g->mu_long) || !isfinite(g->mu_lat))
        return false;
    if (!isfinite(g->rolling_drag_n) || !isfinite(g->hydroplane_ratio))
        return false;
    if (!isfinite(g->effective_slip_peak) || !isfinite(g->new_tire_temp_c))
        return false;
    return grip_bounds(g);
}
