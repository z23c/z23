/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsurfacegrip/zsurfacegrip.h"

#include <stdio.h>

static struct zsg_request sample(enum zsg_surface surface, double wet, double ambient,
                                 double water)
{
    struct zsg_request r = {0};
    r.surface = surface;
    r.tire_compound = ZSG_STREET;
    r.tread_depth = 1;
    r.tire_temp_c = 70;
    r.weather_state.wetness = wet;
    r.weather_state.ambient_c = ambient;
    r.water_depth_mm = water;
    r.speed_mps = 12;
    r.normal_load_n = 4000;
    return r;
}

static int show(const char *name, struct zsg_request r, struct zsg_grip *g)
{
    if (zsg_evaluate(&r, g) != ZCONTRACT_OK)
        return 1;
    printf("%s mu %.4f lat %.4f rr %.1f hydro %.3f slip %.3f temp %.2f\n",
           name, g->mu_long, g->mu_lat, g->rolling_drag_n, g->hydroplane_ratio,
           g->effective_slip_peak, g->new_tire_temp_c);
    return 0;
}

int main(void)
{
    struct zsg_grip dry, rain, flood, snow, ice, mud, sand;
    if (show("dry_asphalt", sample(ZSG_DRY_ASPHALT, 0, 20, 0), &dry))
        return 1;
    if (show("light_rain", sample(ZSG_DRY_ASPHALT, 0.35, 16, 0.4), &rain))
        return 1;
    if (show("standing_water", sample(ZSG_DRY_ASPHALT, 1, 14, 8), &flood))
        return 1;
    if (show("packed_snow", sample(ZSG_PACKED_SNOW, 0, -5, 0), &snow))
        return 1;
    if (show("black_ice", sample(ZSG_DRY_ASPHALT, 1, -8, 0.3), &ice))
        return 1;
    if (show("mud", sample(ZSG_MUD, 0, 12, 0), &mud))
        return 1;
    if (show("sand", sample(ZSG_SAND, 0, 25, 0), &sand))
        return 1;
    if (!(dry.mu_long > rain.mu_long && rain.mu_long > flood.mu_long &&
          flood.mu_long > snow.mu_long && snow.mu_long > ice.mu_long))
        return 1;
    if (!(sand.rolling_drag_n > mud.rolling_drag_n &&
          mud.rolling_drag_n > snow.rolling_drag_n))
        return 1;
    return 0;
}
