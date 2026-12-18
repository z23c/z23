/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zstf_internal.h"

static void zstf_fill_glass(float snow_factor, zmat_pbr *m)
{
    (void)zmat_pbr_preset(ZMAT_PRESET_GLASS, m);
    m->base_color[0] = 0.84f;
    m->base_color[1] = 0.90f;
    m->base_color[2] = 0.94f;
    m->base_color[3] = 0.24f + 0.12f * snow_factor;
    m->roughness = zstf_clampf(0.06f + 0.14f * snow_factor, 0.04f, 0.40f);
    m->reflectance = 0.52f;
}

static void zstf_fill_brick(enum zstf_shop_type shop, float snow_factor, zmat_pbr *m)
{
    static const float k_brick[ZSTF_SHOP_COUNT][3] = {
        { 0.42f, 0.19f, 0.14f }, /* bakery: warm terracotta brick */
        { 0.34f, 0.16f, 0.13f }, /* cafe: dark clinker brick */
        { 0.36f, 0.22f, 0.15f }, /* bookshop: chestnut brick */
        { 0.30f, 0.24f, 0.20f }, /* hardware: weathered brownstone */
        { 0.46f, 0.44f, 0.41f }, /* pharmacy: painted limestone/brick */
        { 0.52f, 0.51f, 0.48f }  /* civic lobby: granite ashlar */
    };
    (void)zmat_pbr_preset(ZMAT_PRESET_CONCRETE, m);
    float frost = 0.22f * snow_factor;
    for (int i = 0; i < 3; ++i) {
        m->base_color[i] = k_brick[shop][i] * (1.0f - frost) + 0.82f * frost;
    }
    m->base_color[3] = 1.0f;
    m->roughness = zstf_clampf(0.84f - 0.12f * snow_factor, 0.50f, 0.96f);
    m->normal_scale = 1.25f;
}

static void zstf_fill_sign(enum zstf_shop_type shop, zmat_pbr *m)
{
    static const float k_emissive[ZSTF_SHOP_COUNT][3] = {
        { 1.00f, 0.58f, 0.18f }, /* bakery: warm amber neon */
        { 1.00f, 0.32f, 0.22f }, /* cafe: coral-red neon */
        { 0.95f, 0.78f, 0.34f }, /* bookshop: warm gold backlit */
        { 0.22f, 0.72f, 1.00f }, /* hardware: cobalt neon */
        { 0.18f, 0.92f, 0.48f }, /* pharmacy: emerald cross backlit */
        { 0.96f, 0.90f, 0.74f }  /* civic lobby: warm ivory halo */
    };
    (void)zmat_pbr_preset(ZMAT_PRESET_GLASS, m);
    m->base_color[0] = 0.12f;
    m->base_color[1] = 0.12f;
    m->base_color[2] = 0.14f;
    m->base_color[3] = 1.0f;
    m->metallic = 0.0f;
    m->roughness = 0.18f;
    for (int i = 0; i < 3; ++i) m->emissive[i] = k_emissive[shop][i];
}

static void zstf_fill_awning(enum zstf_shop_type shop, float snow_factor, zmat_pbr *m)
{
    static const float k_fabric[ZSTF_SHOP_COUNT][3] = {
        { 0.52f, 0.14f, 0.12f }, /* bakery: burgundy canvas */
        { 0.12f, 0.30f, 0.20f }, /* cafe: forest green canvas */
        { 0.15f, 0.22f, 0.42f }, /* bookshop: navy canvas */
        { 0.48f, 0.32f, 0.10f }, /* hardware: ochre canvas */
        { 0.12f, 0.38f, 0.36f }, /* pharmacy: teal canvas */
        { 0.22f, 0.24f, 0.28f }  /* civic lobby: slate canopy */
    };
    (void)zmat_pbr_preset(ZMAT_PRESET_RUBBER, m);
    float dust = 0.60f * snow_factor;
    for (int i = 0; i < 3; ++i) {
        m->base_color[i] = k_fabric[shop][i] * (1.0f - dust) + 0.88f * dust;
    }
    m->base_color[3] = 1.0f;
    m->roughness = 0.88f;
    m->reflectance = 0.32f;
}

static void zstf_fill_snow_and_interior(enum zstf_shop_type shop, bool is_snow, zmat_pbr *m)
{
    (void)zmat_pbr_preset(ZMAT_PRESET_CONCRETE, m);
    if (is_snow) {
        m->base_color[0] = 0.88f;
        m->base_color[1] = 0.91f;
        m->base_color[2] = 0.96f;
        m->base_color[3] = 1.0f;
        m->roughness = 0.72f;
        m->reflectance = 0.42f;
        return;
    }
    static const float k_interior[ZSTF_SHOP_COUNT][3] = {
        { 0.96f, 0.72f, 0.40f }, /* bakery: golden oven warmth */
        { 0.94f, 0.66f, 0.36f }, /* cafe: cozy pendant glow */
        { 0.88f, 0.68f, 0.42f }, /* bookshop: reading lamp amber */
        { 0.92f, 0.88f, 0.78f }, /* hardware: bright shop tube */
        { 0.86f, 0.94f, 0.92f }, /* pharmacy: clean crisp light */
        { 0.94f, 0.84f, 0.62f }  /* civic lobby: chandelier warm white */
    };
    for (int i = 0; i < 3; ++i) {
        m->base_color[i] = k_interior[shop][i] * 0.65f;
        m->emissive[i] = k_interior[shop][i] * 0.75f;
    }
    m->base_color[3] = 1.0f;
    m->roughness = 0.76f;
}

enum zcontract_err zstf_material_preset(enum zstf_shop_type shop,
                                        enum zstf_material_role role,
                                        float snow_factor,
                                        zmat_pbr *out)
{
    if (shop >= ZSTF_SHOP_COUNT || role >= ZSTF_MAT_ROLE_COUNT || !out ||
        !isfinite(snow_factor) || snow_factor < 0.0f || snow_factor > 1.0f) {
        return ZCONTRACT_INVALID_ARG;
    }
    zmat_pbr m;
    memset(&m, 0, sizeof(m));
    if (role == ZSTF_MAT_DISPLAY_GLASS) zstf_fill_glass(snow_factor, &m);
    else if (role == ZSTF_MAT_FACADE_BRICK) zstf_fill_brick(shop, snow_factor, &m);
    else if (role == ZSTF_MAT_EMISSIVE_SIGN) zstf_fill_sign(shop, &m);
    else if (role == ZSTF_MAT_AWNING_FABRIC) zstf_fill_awning(shop, snow_factor, &m);
    else if (role == ZSTF_MAT_SNOW_DUST) zstf_fill_snow_and_interior(shop, true, &m);
    else zstf_fill_snow_and_interior(shop, false, &m);

    if (!zmat_pbr_validate(&m)) return ZCONTRACT_CORRUPT;
    *out = m;
    return ZCONTRACT_OK;
}
