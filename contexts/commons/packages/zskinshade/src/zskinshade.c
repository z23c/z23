/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zss_internal.h"

bool zss_skin_valid(const zss_skin *skin)
{
    return skin && zss_in(skin->melanin, 0, 1) && zss_in(skin->hemoglobin, 0, 1) &&
           zss_in(skin->oiliness, 0, 1) && zss_in(skin->oil_roughness, 0.01, 1) &&
           zss_in(skin->pore_roughness, 0.01, 1) && zss_profile_valid(&skin->profile);
}

enum zcontract_err zss_skin_init(double melanin, double hemoglobin, double oiliness,
                                zss_skin *out)
{
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    if (!zss_in(melanin, 0, 1) || !zss_in(hemoglobin, 0, 1) || !zss_in(oiliness, 0, 1))
        return ZCONTRACT_OUT_OF_RANGE;

    /* Pigment absorption shortens the effective diffusion length. */
    double scale = 1.0 - 0.35 * melanin;
    *out = (zss_skin){
        .melanin = melanin, .hemoglobin = hemoglobin, .oiliness = oiliness,
        .oil_roughness = 0.45 - 0.20 * oiliness, .pore_roughness = 0.70,
        .profile = {{0.0036 * scale * (1.0 - 0.08 * hemoglobin),
                     0.0016 * scale * (1.0 - 0.25 * hemoglobin),
                     0.0008 * scale * (1.0 - 0.18 * hemoglobin)}}
    };
    return ZCONTRACT_OK;
}

enum zcontract_err zss_skin_preset(zss_preset preset, zss_skin *out)
{
    static const double pigment[ZSS_PRESET_COUNT][3] = {
        {0.05, 0.35, 0.45}, {0.16, 0.50, 0.35}, {0.32, 0.32, 0.50},
        {0.49, 0.24, 0.60}, {0.70, 0.40, 0.45}, {0.90, 0.38, 0.55}
    };
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    if ((unsigned)preset >= ZSS_PRESET_COUNT)
        return ZCONTRACT_OUT_OF_RANGE;
    return zss_skin_init(pigment[preset][0], pigment[preset][1], pigment[preset][2], out);
}

zrc_vec3 zss_albedo(const zss_skin *skin)
{
    double m = skin->melanin, h = skin->hemoglobin;
    /* Effective optical depths for the red, green and blue bands. */
    return (zrc_vec3){0.87 * exp(-1.80 * m - 0.18 * h),
                      0.71 * exp(-2.65 * m - 0.78 * h),
                      0.58 * exp(-3.40 * m - 0.48 * h)};
}

enum zcontract_err zss_diffuse_albedo(const zss_skin *skin, zrc_vec3 *out)
{
    if (!skin || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!zss_skin_valid(skin))
        return ZCONTRACT_OUT_OF_RANGE;
    *out = zss_albedo(skin);
    return ZCONTRACT_OK;
}
