/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zws_internal.h"

static double mix(double a, double b, double weight)
{
    return a + (b - a) * weight;
}

static zmat_pbr wet_material(const zmat_pbr *dry, double wetness,
                            double porosity, double puddle)
{
    zmat_pbr material = *dry;
    double film = fmax(wetness, puddle);
    double darkening = porosity * film * (1 - dry->metallic);
    for (unsigned i = 0; i < 3; ++i) {
        double albedo = dry->base_color[i];
        material.base_color[i] = (float)(albedo * (1 - darkening * (1 - albedo)));
    }

    double roughness = fmax(0.02, dry->roughness);
    roughness = mix(roughness, fmin(roughness, 0.08), film);
    material.roughness = (float)mix(roughness, 0.02, puddle);

    /* Match the dielectric F0 convention of the metallic-roughness evaluator.
     * Standing water replaces the conductor response as coverage increases. */
    double reflectance = dry->reflectance;
    material.reflectance = (float)sqrt(mix(reflectance * reflectance,
                                          ZWS_WATER_F0 / 0.16, film));
    material.metallic = (float)(dry->metallic * (1 - puddle));
    return material;
}

enum zcontract_err zws_apply(const zws_state *state, const zws_surface *surface,
                             const zmat_pbr *dry, const zrc_vec3 *shading_normal,
                             const zws_ripple *ripple, zws_sample *out)
{
    double capacity_mm;
    zrc_vec3 normal;
    if (!out || !zws_state_valid(state) || !zws_pool_capacity(surface, &capacity_mm)
        || !zmat_pbr_validate(dry) || !shading_normal
        || !zws_unit_vector(*shading_normal, &normal) || !zws_ripple_valid(ripple))
        return ZCONTRACT_INVALID_ARG;

    double cover = fmin(1, fmin(state->puddle_depth_mm, capacity_mm));
    cover = cover * cover * (3 - 2 * cover);
    if (cover > 0) {
        double rain = ripple->rain_rate_mm_h * (1 - surface->shelter);
        zrc_vec3 water = zws_ripple_plane(ripple, rain);
        zrc_vec3 blended = {
            mix(normal.x, water.x, cover),
            mix(normal.y, water.y, cover),
            mix(normal.z, water.z, cover)
        };
        if (!zws_unit_vector(blended, &normal))
            normal = water;
    }
    *out = (zws_sample){
        .material = wet_material(dry, state->wetness, surface->porosity, cover),
        .normal = normal
    };
    return ZCONTRACT_OK;
}
