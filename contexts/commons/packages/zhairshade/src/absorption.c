/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhairshade_internal.h"
#include <math.h>

static bool fraction(double value)
{
    return value >= 0.0 && value <= 1.0;
}

enum zcontract_err zhs_material_preset(zhs_preset preset, zhs_material *out)
{
    static const zhs_material presets[ZHS_PRESET_COUNT] = {
        [ZHS_JET_BLACK]     = {0.99, 0.02, 0.28, ZHS_PI / 60.0, 1.55, {1, 1, 1}},
        [ZHS_DARK_BROWN]    = {0.77, 0.08, 0.32, ZHS_PI / 60.0, 1.55, {1, 1, 1}},
        [ZHS_CHESTNUT]      = {0.52, 0.27, 0.30, ZHS_PI / 60.0, 1.55, {1, 1, 1}},
        [ZHS_AUBURN_RED]    = {0.58, 0.90, 0.32, ZHS_PI / 60.0, 1.55, {1, 1, 1}},
        [ZHS_GOLDEN_BLONDE] = {0.16, 0.54, 0.34, ZHS_PI / 60.0, 1.55, {1, 1, 1}},
        [ZHS_SILVER_GRAY]   = {0.00, 0.00, 0.39, ZHS_PI / 60.0, 1.55, {.97, .97, .97}},
    };
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    if ((unsigned)preset >= ZHS_PRESET_COUNT)
        return ZCONTRACT_OUT_OF_RANGE;
    *out = presets[preset];
    return ZCONTRACT_OK;
}

static double absorption(double eumelanin, double pheomelanin, double tint,
                         double dark, double red)
{
    /* Finite optical depth for an artist's fully blocked dye channel. */
    return eumelanin * dark + pheomelanin * red - 0.5 * log(fmax(tint, 1e-12));
}

enum zcontract_err zhs_melanin_to_sigma_a(double melanin, double redness,
                                         zrc_vec3 dye_tint, zrc_vec3 *out)
{
    if (!out || !isfinite(melanin) || !isfinite(redness) ||
        !isfinite(dye_tint.x) || !isfinite(dye_tint.y) || !isfinite(dye_tint.z))
        return ZCONTRACT_INVALID_ARG;
    if (!fraction(melanin) || !fraction(redness) ||
        !fraction(dye_tint.x) || !fraction(dye_tint.y) || !fraction(dye_tint.z))
        return ZCONTRACT_OUT_OF_RANGE;

    double concentration = -log1p(-0.98 * melanin);
    double eumelanin = concentration * (1.0 - redness);
    double pheomelanin = concentration * redness;
    /* Eumelanin matches the material RGB basis. Pheomelanin filters red less. */
    *out = (zrc_vec3){
        absorption(eumelanin, pheomelanin, dye_tint.x, 0.419, 0.187),
        absorption(eumelanin, pheomelanin, dye_tint.y, 0.697, 0.400),
        absorption(eumelanin, pheomelanin, dye_tint.z, 1.370, 1.050),
    };
    return ZCONTRACT_OK;
}

enum zcontract_err zhs_build_model(const zhs_material *material, zhs_model *out)
{
    if (!material || !isfinite(material->roughness) ||
        !isfinite(material->cuticle_tilt_rad) || !isfinite(material->ior))
        return ZCONTRACT_INVALID_ARG;
    if (!fraction(material->roughness) || material->cuticle_tilt_rad < 0.0 ||
        material->cuticle_tilt_rad > ZHS_MAX_CUTICLE_TILT_RAD ||
        material->ior < ZHS_MIN_IOR || material->ior > ZHS_MAX_IOR)
        return ZCONTRACT_OUT_OF_RANGE;

    zrc_vec3 sigma_a;
    enum zcontract_err status = zhs_melanin_to_sigma_a(
        material->melanin, material->redness, material->dye_tint, &sigma_a);
    if (status != ZCONTRACT_OK)
        return status;

    double roughness = material->roughness;
    double alpha = material->cuticle_tilt_rad;
    double longitudinal = 0.025 + 0.30 * roughness * roughness;
    *out = (zhs_model){
        .ior = material->ior,
        .azimuth_scale = 0.04 + roughness * (0.28 + 0.70 * roughness),
        .longitudinal = {
            {-2.0 * alpha, longitudinal},
            {alpha, 0.75 * longitudinal},
            {4.0 * alpha, 1.55 * longitudinal},
        },
        .sigma_a = sigma_a,
    };
    return ZCONTRACT_OK;
}
