/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsurfacegrip_internal.h"

#include "ztire/ztire.h"

#include <math.h>

enum zcontract_err zsg_material_lookup(enum zsg_surface surface, struct zsg_material *out)
{
    const struct zsg_row *row;
    struct zsg_material copy;

    if (!out)
        return ZCONTRACT_INVALID_ARG;
    if ((unsigned)surface >= ZSG_SURFACE_COUNT)
        return ZCONTRACT_INVALID_ARG;
    row = zsg_row_at((int)surface);
    copy.mu_peak = row->mu_peak;
    copy.mu_slide = row->mu_slide;
    copy.slip_opt = row->slip_opt;
    copy.c_rr = row->c_rr;
    copy.sinkage = row->sinkage;
    copy.roughness_m = row->roughness_m;
    *out = copy;
    return ZCONTRACT_OK;
}

static bool unit_interval(double v)
{
    return isfinite(v) && v >= 0.0 && v <= 1.0;
}

static bool snow_depth_ok(double v)
{
    return isfinite(v) && v >= 0.0;
}

enum zcontract_err zsg_weather_import(const zwx_surface *surface, double ambient_c,
                                     struct zsg_weather *weather, double *water_depth_mm)
{
    struct zsg_weather copy;
    double snow, water;

    if (!surface || !weather || !water_depth_mm)
        return ZCONTRACT_INVALID_ARG;
    if (!unit_interval(surface->wetness))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!unit_interval(surface->puddle_depth))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!snow_depth_ok(surface->snow_depth_m))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!isfinite(surface->roughness) || !isfinite(surface->grip))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!isfinite(ambient_c))
        return ZCONTRACT_OUT_OF_RANGE;
    snow = surface->snow_depth_m / 0.05;
    if (snow > 1.0)
        snow = 1.0;
    copy.wetness = surface->wetness;
    copy.snow_cover = snow;
    copy.ambient_c = ambient_c;
    water = surface->puddle_depth * 12.0;
    *weather = copy;
    *water_depth_mm = water;
    return ZCONTRACT_OK;
}

enum zcontract_err zsg_surface_from_chassis(enum zchassis_surface surface,
                                           enum zsg_surface *out)
{
    enum zsg_surface mapped;

    if (!out)
        return ZCONTRACT_INVALID_ARG;
    if (surface == ZC_DRY || surface == ZC_WET)
        mapped = ZSG_DRY_ASPHALT;
    else if (surface == ZC_GRAVEL)
        mapped = ZSG_GRAVEL;
    else if (surface == ZC_ICE)
        mapped = ZSG_ICE;
    else
        return ZCONTRACT_INVALID_ARG;
    *out = mapped;
    return ZCONTRACT_OK;
}

enum zcontract_err zsg_reference_onset(double load_n, double *speed_mps)
{
    double kpa, speed;

    if (!speed_mps)
        return ZCONTRACT_INVALID_ARG;
    if (!isfinite(load_n) || load_n < 0.0)
        return ZCONTRACT_OUT_OF_RANGE;
    kpa = load_n / 24.0;
    if (kpa < 1.0)
        kpa = 1.0;
    speed = ztire_default().hydro_coefficient * sqrt(kpa);
    if (!isfinite(speed) || speed <= 0.0)
        return ZCONTRACT_OUT_OF_RANGE;
    *speed_mps = speed;
    return ZCONTRACT_OK;
}
