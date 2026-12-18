/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zfl_internal.h"

#include <string.h>

struct zfl_preset {
    struct zfl_mode modes[ZFL_MAX_MODES];
    uint32_t count;
    float burst_ms;
    float lp_coef;
    float click_gain;
};

static const struct zfl_preset k_presets[ZFL_MAT_COUNT] = {
    [ZFL_MAT_WOOD_LANE] = {
        .count = 5,
        .burst_ms = 1.5f,
        .lp_coef = 0.20f,
        .click_gain = 0.22f,
        .modes = {
            {95.0f, 0.14f, 0.90f, 7.0f},
            {142.0f, 0.09f, 0.48f, 6.0f},
            {214.0f, 0.06f, 0.30f, 5.0f},
            {318.0f, 0.04f, 0.16f, 4.0f},
            {476.0f, 0.025f, 0.08f, 3.0f}
        }
    },
    [ZFL_MAT_BOWLING_PIN] = {
        .count = 4,
        .burst_ms = 1.2f,
        .lp_coef = 0.48f,
        .click_gain = 0.30f,
        .modes = {
            {520.0f, 0.080f, 0.85f, 18.0f},
            {1180.0f, 0.055f, 0.70f, 24.0f},
            {2450.0f, 0.035f, 0.48f, 28.0f},
            {3360.0f, 0.020f, 0.18f, 16.0f}
        }
    },
    [ZFL_MAT_STONE] = {
        .count = 4,
        .burst_ms = 1.4f,
        .lp_coef = 0.32f,
        .click_gain = 0.24f,
        .modes = {
            {160.0f, 0.28f, 0.75f, 30.0f},
            {380.0f, 0.20f, 0.55f, 36.0f},
            {910.0f, 0.14f, 0.32f, 28.0f},
            {1740.0f, 0.08f, 0.16f, 22.0f}
        }
    },
    [ZFL_MAT_METAL] = {
        .count = 4,
        .burst_ms = 1.8f,
        .lp_coef = 0.12f,
        .click_gain = 0.10f,
        .modes = {
            {220.0f, 2.6f, 0.62f, 80.0f},
            {554.0f, 3.1f, 0.48f, 120.0f},
            {880.0f, 2.4f, 0.34f, 96.0f},
            {1760.0f, 1.8f, 0.18f, 70.0f}
        }
    },
    [ZFL_MAT_GLASS] = {
        .count = 4,
        .burst_ms = 1.0f,
        .lp_coef = 0.62f,
        .click_gain = 0.26f,
        .modes = {
            {1860.0f, 0.30f, 0.40f, 60.0f},
            {3120.0f, 0.22f, 0.62f, 84.0f},
            {4980.0f, 0.14f, 0.36f, 70.0f},
            {6400.0f, 0.08f, 0.18f, 48.0f}
        }
    },
    [ZFL_MAT_WATER_SPLASH] = {
        .count = 4,
        .burst_ms = 4.5f,
        .lp_coef = 0.38f,
        .click_gain = 0.62f,
        .modes = {
            {240.0f, 0.045f, 0.35f, 1.4f},
            {620.0f, 0.035f, 0.70f, 1.6f},
            {1280.0f, 0.028f, 0.50f, 1.5f},
            {2100.0f, 0.020f, 0.28f, 1.3f}
        }
    }
};

static const struct zfl_preset *preset_of(enum zfl_material material)
{
    if ((unsigned)material >= (unsigned)ZFL_MAT_COUNT)
        return NULL;
    return &k_presets[material];
}

enum zfl_err zfl_bank_preset(enum zfl_material material, struct zfl_bank *out)
{
    const struct zfl_preset *preset;
    struct zfl_bank bank;
    uint32_t i;
    if (!out)
        return ZFL_INVALID_ARG;
    preset = preset_of(material);
    if (!preset)
        return ZFL_OUT_OF_RANGE;
    memset(&bank, 0, sizeof bank);
    bank.material = material;
    bank.mode_count = preset->count;
    for (i = 0; i < preset->count; i++)
        bank.modes[i] = preset->modes[i];
    *out = bank;
    return ZFL_OK;
}

enum zfl_err zfl_click_for(enum zfl_material material, struct zfl_click_spec *out)
{
    const struct zfl_preset *preset;
    struct zfl_click_spec spec;
    if (!out)
        return ZFL_INVALID_ARG;
    preset = preset_of(material);
    if (!preset)
        return ZFL_OUT_OF_RANGE;
    spec.burst_ms = preset->burst_ms;
    spec.lp_coef = preset->lp_coef;
    spec.click_gain = preset->click_gain;
    *out = spec;
    return ZFL_OK;
}
