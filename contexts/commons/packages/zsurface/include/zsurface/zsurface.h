/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSURFACE_H
#define ZSURFACE_H

#include "zcontract/zcontract.h"

typedef uint32_t zsrf_id;
enum {
    ZSRF_ASPHALT = 1, ZSRF_CONCRETE, ZSRF_GRAVEL, ZSRF_DIRT, ZSRF_GRASS,
    ZSRF_MUD, ZSRF_SNOW, ZSRF_ICE, ZSRF_WOOD, ZSRF_METAL, ZSRF_GLASS,
    ZSRF_WATER, ZSRF_SAND, ZSRF_FOLIAGE,
    ZSRF_BUILTIN_COUNT = ZSRF_FOLIAGE,
    ZSRF_CAPACITY = 64
};

typedef enum {
    ZSRF_SOUND_MUTED, ZSRF_SOUND_SOFT, ZSRF_SOUND_GRIT,
    ZSRF_SOUND_SOLID, ZSRF_SOUND_RING
} zsrf_sound_class;

typedef enum {
    ZSRF_FX_NONE, ZSRF_FX_DUST, ZSRF_FX_SPARK, ZSRF_FX_SPLASH, ZSRF_FX_CHIPS
} zsrf_fx_class;

enum { ZSRF_LOW, ZSRF_MID, ZSRF_HIGH, ZSRF_BAND_COUNT };

typedef struct {
    double mu_static, mu_kinetic, c_rr, e;
    double tire_abrasion, sinkage_stiffness_pa_per_m;
    double absorption[ZSRF_BAND_COUNT];
    double footstep_loudness, transmission_loss_db;
    double density_kg_m3, penetration_resistance_pa;
    double porosity, puddle_capacity_m, wet_darkening, mud_susceptibility;
    zsrf_sound_class footstep_class;
    zsrf_fx_class impact_fx;
} zsrf_props;

typedef struct {
    zsrf_id id;
    zsrf_props props;
} zsrf_entry;

/* Caller-owned storage. Initialize before use and modify only through the API. */
typedef struct {
    size_t count;
    zsrf_entry entries[ZSRF_CAPACITY];
} zsrf_registry;

typedef struct {
    double mu_static, mu_kinetic, e;
    zsrf_sound_class impact_class;
} zsrf_pair;

/* All failures leave caller storage unchanged. ID zero is reserved. */
enum zcontract_err zsrf_registry_init(zsrf_registry *registry);
enum zcontract_err zsrf_register(zsrf_registry *registry, zsrf_id id,
                                const zsrf_props *props);
enum zcontract_err zsrf_lookup(const zsrf_registry *registry, zsrf_id id,
                              zsrf_props *out);

/* Evaluate from base properties each time. The result can replace the input.
 * Base wet_darkening is the maximum removed fraction of linear albedo.
 * Effective wet_darkening is the actual removed fraction at this wetness. */
enum zcontract_err zsrf_eval_env(const zsrf_props *props, double wetness,
                                double snow_depth_m, double ice_film, double temp_c,
                                zsrf_props *out_effective);

/* Friction uses geometric means, restitution uses the greater value, and
 * acoustic impacts take the higher sound class. Inputs can be base or effective. */
enum zcontract_err zsrf_contact_pair(const zsrf_props *a, const zsrf_props *b,
                                    zsrf_pair *out_pair);

#endif
