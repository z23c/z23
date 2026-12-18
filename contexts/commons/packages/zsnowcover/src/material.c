/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsc_internal.h"
#include <math.h>

static double crystal_glint(uint32_t seed)
{
    /* Stable sparse highlights from a cell seed, using a 32-bit integer mix. */
    seed ^= seed >> 16;
    seed *= UINT32_C(0x7feb352d);
    seed ^= seed >> 15;
    seed *= UINT32_C(0x846ca68b);
    seed ^= seed >> 16;
    double grain = (seed & UINT32_C(255)) / 255.0;
    return grain * grain * grain * grain;
}

static zmat_pbr snow_material(const zsc_state *s, const zmat_pbr *base,
                             double cover, uint32_t seed)
{
    if (cover == 0.0)
        return *base;
    double fresh = (s->albedo - ZSC_WET_ALBEDO) / (ZSC_FRESH_ALBEDO - ZSC_WET_ALBEDO);
    double reflectance = 0.45 + 0.10 * fresh * crystal_glint(seed);
    zmat_pbr out = *base;
    for (unsigned i = 0; i < 3; ++i) {
        out.base_color[i] = (float)zsc_mix(base->base_color[i], s->albedo, cover);
        out.emissive[i] = (float)zsc_mix(base->emissive[i], 0.0, cover);
    }
    out.base_color[3] = (float)zsc_mix(base->base_color[3], 1.0, cover);
    out.metallic = (float)zsc_mix(base->metallic, 0.0, cover);
    out.roughness = (float)zsc_mix(base->roughness, 0.32 + 0.48 * fresh, cover);
    /* Keep the glint inside the existing Fresnel term. */
    out.reflectance = (float)zsc_mix(base->reflectance, reflectance, cover);
    out.normal_scale = (float)zsc_mix(base->normal_scale, 0.2, cover);
    out.ao_strength = (float)zsc_mix(base->ao_strength, 1.0, cover);
    return out;
}

static bool pbr_finite(const zmat_pbr *m)
{
    for (int i = 0; i < 4; ++i)
        if (!isfinite(m->base_color[i]))
            return false;
    for (int i = 0; i < 3; ++i)
        if (!isfinite(m->emissive[i]))
            return false;
    return isfinite(m->metallic) && isfinite(m->roughness) &&
           isfinite(m->reflectance) && isfinite(m->normal_scale) &&
           isfinite(m->ao_strength);
}

enum zcontract_err zsc_modulate(const zsc_state *s, const zsc_config *c,
                               const zmat_pbr *base, zrc_vec3 geometric,
                               zrc_vec3 detailed, uint32_t seed,
                               zmat_pbr *out_material, zrc_vec3 *out_normal)
{
    if (!base || !out_material || !out_normal)
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zsc_validate(s, c);
    if (err != ZCONTRACT_OK)
        return err;
    if (!pbr_finite(base))
        return ZCONTRACT_INVALID_ARG;
    if (!zmat_pbr_validate(base))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zsc_unit(geometric, &geometric) || !zsc_unit(detailed, &detailed))
        return ZCONTRACT_INVALID_ARG;

    double cover = zsc_cover(s->depth_m, c->full_cover_depth_m);
    zmat_pbr material = snow_material(s, base, cover, seed);
    zrc_vec3 blended = {
        zsc_mix(detailed.x, geometric.x, cover),
        zsc_mix(detailed.y, geometric.y, cover),
        zsc_mix(detailed.z, geometric.z, cover)
    };
    zrc_vec3 normal;
    if (!zsc_unit(blended, &normal))
        normal = geometric;
    *out_material = material;
    *out_normal = normal;
    return ZCONTRACT_OK;
}
