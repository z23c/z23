/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsurfacegrip_internal.h"

#include <math.h>

double zsg_thermal_factor(int compound, double temp_c)
{
    const struct zsg_therm *t = zsg_therm_at(compound);
    double z = (temp_c - t->opt_c) / t->width_c;

    if (z > 8.0)
        z = 8.0;
    if (z < -8.0)
        z = -8.0;
    return t->floor_g + (1.0 - t->floor_g) * exp(-0.5 * z * z);
}

double zsg_next_temp(const struct zsg_request *req, double hydro, double mu)
{
    double load_k = req->normal_load_n / 4000.0;
    double gap = 1.15 - mu;
    double heat, cool, next;

    if (gap < 0.0)
        gap = 0.0;
    heat = 0.035 * req->speed_mps * load_k * gap;
    cool = (0.06 + 0.20 * req->weather_state.wetness + 0.30 * hydro) *
           (req->tire_temp_c - req->weather_state.ambient_c);
    next = req->tire_temp_c + heat - cool;
    if (next < -80.0)
        next = -80.0;
    if (next > 220.0)
        next = 220.0;
    return next;
}
