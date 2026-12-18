/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSURFACEGRIP_H
#define ZSURFACEGRIP_H

#include "zchassis/zchassis.h"
#include "zcontract/zcontract.h"
#include "zweather/zweather.h"

/* Caller-owned tire-surface grip. Storage stays with the caller.
 * Speeds are m/s, loads are newtons, depths are millimetres, temperatures
 * are Celsius. Fractions are in [0, 1]. A failed call leaves every output
 * byte unchanged. mu_long and mu_lat stay in (0, 2.5].
 */

enum zsg_surface {
    ZSG_DRY_ASPHALT = 0,
    ZSG_CONCRETE,
    ZSG_COBBLESTONE,
    ZSG_GRAVEL,
    ZSG_DIRT,
    ZSG_GRASS,
    ZSG_MUD,
    ZSG_SAND,
    ZSG_PACKED_SNOW,
    ZSG_ICE,
    ZSG_SURFACE_COUNT
};

enum zsg_compound {
    ZSG_STREET = 0,
    ZSG_SPORT,
    ZSG_OFFROAD_AT,
    ZSG_WINTER_STUDDED,
    ZSG_SLICK,
    ZSG_COMPOUND_COUNT
};

struct zsg_weather {
    double wetness;
    double snow_cover;
    double ambient_c;
};

struct zsg_request {
    enum zsg_surface surface;
    enum zsg_compound tire_compound;
    double tread_depth;
    double tire_temp_c;
    struct zsg_weather weather_state;
    double water_depth_mm;
    double speed_mps;
    double normal_load_n;
};

struct zsg_grip {
    double mu_long;
    double mu_lat;
    double rolling_drag_n;
    double hydroplane_ratio;
    double effective_slip_peak;
    double new_tire_temp_c;
};

struct zsg_material {
    double mu_peak;
    double mu_slide;
    double slip_opt;
    double c_rr;
    double sinkage;
    double roughness_m;
};

enum zcontract_err zsg_evaluate(const struct zsg_request *req, struct zsg_grip *out);

enum zcontract_err zsg_material_lookup(enum zsg_surface surface, struct zsg_material *out);

/* puddle_depth in [0, 1] maps to 0..12 mm. Snow cover saturates at 5 cm. */
enum zcontract_err zsg_weather_import(const zwx_surface *surface, double ambient_c,
                                     struct zsg_weather *weather, double *water_depth_mm);

/* ZC_DRY and ZC_WET both select dry asphalt. Wetness stays on the request. */
enum zcontract_err zsg_surface_from_chassis(enum zchassis_surface surface,
                                           enum zsg_surface *out);

/* Onset speed from the pinned tire model's hydro coefficient at this load. */
enum zcontract_err zsg_reference_onset(double load_n, double *speed_mps);

#endif
