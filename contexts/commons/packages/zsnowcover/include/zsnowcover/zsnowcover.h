/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSNOWCOVER_H
#define ZSNOWCOVER_H

#include <zcontract/zcontract.h>
#include <zmaterial/zmaterial.h>
#include <zrendercfg/zrendercfg.h>
#include <zweather/zweather.h>

typedef struct {
    double max_repose_deg;       /* (0, 90], exclusive deposition cutoff */
    double full_cover_depth_m;   /* positive */
} zsc_config;

typedef struct {
    double depth_m;
    double density_kg_m3;
    double albedo;
    double cover;
    double melt_rate_mps;       /* average snow depth lost to melt alone */
    double runoff_mmps;         /* average liquid water equivalent */
} zsc_state;

typedef struct {
    zrc_vec3 surface_normal;    /* geometric normal in +Y-up world space */
    zwx_vec3 wind_mps;          /* velocity toward the downwind direction */
    double temp_c;
    double solar_w_m2;          /* incident irradiance at the surface */
    double shelter;             /* fraction of snowfall blocked, [0, 1] */
} zsc_environment;

/* Start bare with a zero-initialized zsc_state. A seeded pack with positive
 * depth needs density in [120, 450] kg/m3 and albedo in [0.55, 0.85].
 * All calls preserve outputs on error. Null and non-finite inputs return
 * INVALID_ARG, finite values outside their domain return OUT_OF_RANGE. */
zsc_config zsc_defaults(void);

/* Uses nonnegative weather->snow_rate_mm_h (liquid water equivalent).
 * Other weather fields must be finite and do not affect the pack. A zero-second
 * step updates cover and clears the two rates while leaving the pack intact.
 * The deposition gate controls incoming snow. Existing snow melts in place. */
enum zcontract_err zsc_step(zsc_state *state, const zsc_config *config,
                           const zwx_conditions *weather,
                           const zsc_environment *environment, double dt_s);

/* Recomputes cover from depth. Both normals are nonzero world-space
 * directions. At antipodal cancellation the geometric normal wins.
 * grain_seed should be stable for a given surface sample. Output normal is
 * unit length. out_material may alias base. Keep the two outputs disjoint. */
enum zcontract_err zsc_modulate(const zsc_state *state, const zsc_config *config,
                               const zmat_pbr *base, zrc_vec3 geometric_normal,
                               zrc_vec3 detailed_normal, uint32_t grain_seed,
                               zmat_pbr *out_material, zrc_vec3 *out_normal);

#endif
