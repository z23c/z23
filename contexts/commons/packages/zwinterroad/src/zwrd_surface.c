/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwrd_internal.h"

static enum zwrd_surface_class zwrd_classify_surface(double snow_cov,
                                                     double slush_frac,
                                                     double ice_frac,
                                                     double wetness)
{
    if (ice_frac >= 0.35 && snow_cov < 0.35) return ZWRD_SURF_BLACK_ICE;
    if (snow_cov >= 0.45) return ZWRD_SURF_PACKED_SNOW;
    if (slush_frac >= 0.25) return ZWRD_SURF_SLUSH;
    if (wetness >= 0.15) return ZWRD_SURF_WET_ASPHALT;
    return ZWRD_SURF_DRY_ASPHALT;
}

static void zwrd_compute_shader_params(const struct zwrd_cell *c,
                                       struct zwrd_surface_params *p)
{
    /* Dry asphalt -> darkened wet asphalt -> grey slush -> bright white snow -> mirror black ice. */
    float dry_rgb[3] = { 0.14f, 0.145f, 0.155f };
    float wet_rgb[3] = { 0.055f, 0.060f, 0.068f };
    float snow_rgb[3] = { 0.82f, 0.86f, 0.92f };
    float slush_rgb[3] = { 0.36f, 0.38f, 0.42f };

    float w_wet = (float)p->wetness;
    float w_snow = (float)p->snow_cover;
    float w_slush = (float)p->slush_fraction;
    float w_ice = (float)p->black_ice_fraction;

    for (int i = 0; i < 3; ++i) {
        float base = dry_rgb[i] * (1.0f - w_wet) + wet_rgb[i] * w_wet;
        base = base * (1.0f - w_slush) + slush_rgb[i] * w_slush;
        base = base * (1.0f - w_snow) + snow_rgb[i] * w_snow;
        base = base * (1.0f - 0.55f * w_ice) + wet_rgb[i] * (0.55f * w_ice);
        p->albedo[i] = (float)zwrd_clamp((double)base, 0.02, 0.98);
    }

    double rough = 0.78 - 0.58 * p->wetness + 0.14 * p->snow_cover - 0.56 * p->black_ice_fraction;
    p->roughness = (float)zwrd_clamp(rough, 0.04, 0.96);

    double spec = 0.22 + 0.62 * p->wetness + 0.70 * p->black_ice_fraction - 0.20 * p->snow_cover;
    p->specularity = (float)zwrd_clamp(spec, 0.08, 0.98);

    double puddle = (p->wetness * (1.0 - p->snow_cover)) * 0.85 + p->black_ice_fraction * 0.92;
    p->puddle_reflectivity = (float)zwrd_clamp(puddle, 0.0, 0.96);

    double dry_salt = (1.0 - p->wetness) * zwrd_clamp(c->salt_g_m2 / 80.0, 0.0, 1.0);
    p->salt_frost_mask = (float)zwrd_clamp(dry_salt, 0.0, 1.0);
}

enum zcontract_err zwrd_cell_eval_surface(const struct zwrd_cell *cell,
                                          struct zwrd_surface_params *out)
{
    if (!zwrd_cell_valid(cell) || !out) return ZCONTRACT_INVALID_ARG;
    struct zwrd_surface_params p;
    memset(&p, 0, sizeof(p));

    (void)zwrd_cell_brine_fraction(cell, &p.brine_mass_frac);
    (void)zwrd_nacl_freezing_point_c(p.brine_mass_frac, &p.freeze_point_c);

    /* 1 kg/m^2 water = 1.0 mm depth. Wetness saturates at 1.5 mm film; snow near 12 kg/m^2. */
    p.water_depth_mm = zwrd_clamp(cell->water_kg_m2 + 0.45 * cell->slush_kg_m2, 0.0, 25.0);
    p.wetness = zwrd_clamp(p.water_depth_mm / 1.5, 0.0, 1.0);
    p.snow_cover = zwrd_clamp(cell->snow_kg_m2 / 12.0, 0.0, 1.0);
    p.slush_fraction = zwrd_clamp(cell->slush_kg_m2 / 8.0, 0.0, 1.0);
    /* A 0.5 mm (0.5 kg/m^2) glaze forms a continuous black-ice sheet over asphalt. */
    p.black_ice_fraction = zwrd_clamp(cell->black_ice_kg_m2 / 0.5, 0.0, 1.0);
    p.dominant_class = zwrd_classify_surface(p.snow_cover, p.slush_fraction,
                                             p.black_ice_fraction, p.wetness);

    /* Weighted tire grip consistent with zsurfacegrip asphalt(0.95), wet(0.68), snow(0.32), ice(0.12). */
    double mu_base = 0.95 - 0.27 * p.wetness;
    mu_base = mu_base * (1.0 - 0.52 * p.slush_fraction) + 0.36 * (0.52 * p.slush_fraction);
    mu_base = mu_base * (1.0 - p.snow_cover) + 0.32 * p.snow_cover;
    mu_base = mu_base * (1.0 - p.black_ice_fraction) + 0.11 * p.black_ice_fraction;

    p.mu_peak = zwrd_clamp(mu_base, 0.08, 1.05);
    p.mu_slide = zwrd_clamp(p.mu_peak * (0.76 - 0.18 * p.black_ice_fraction), 0.05, 0.90);
    p.rolling_resistance_crr = zwrd_clamp(
        0.012 + 0.008 * p.wetness + 0.032 * p.slush_fraction + 0.045 * p.snow_cover,
        0.010, 0.18);

    zwrd_compute_shader_params(cell, &p);
    *out = p;
    return ZCONTRACT_OK;
}

enum zcontract_err zwrd_grid_sample(const struct zwrd_grid *grid,
                                    double world_x, double world_z,
                                    struct zwrd_surface_params *out)
{
    if (!zwrd_grid_valid(grid) || !out || !isfinite(world_x) || !isfinite(world_z)) {
        return ZCONTRACT_INVALID_ARG;
    }
    double fx = (world_x - grid->origin_x) / grid->cell_size_m;
    double fz = (world_z - grid->origin_z) / grid->cell_size_m;
    if (fx < 0.0 || fz < 0.0 || fx >= (double)grid->width || fz >= (double)grid->height) {
        return ZCONTRACT_OUT_OF_RANGE;
    }
    uint32_t gx = (uint32_t)floor(fx);
    uint32_t gz = (uint32_t)floor(fz);
    if (gx >= grid->width) gx = grid->width - 1u;
    if (gz >= grid->height) gz = grid->height - 1u;
    return zwrd_cell_eval_surface(&grid->cells[gz * grid->width + gx], out);
}
