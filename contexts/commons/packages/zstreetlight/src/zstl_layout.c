/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zstl_internal.h"

static bool zstl_spec_grid_valid(const struct zstl_downtown_spec *s)
{
    if (s->grid_cols == 0u || s->grid_rows == 0u) return false;
    if (s->grid_cols > 16u || s->grid_rows > 16u) return false;
    return (uint64_t)s->grid_cols * (uint64_t)s->grid_rows <= 16u;
}

static bool zstl_spec_valid(const struct zstl_downtown_spec *s)
{
    if (!s || !zstl_spec_grid_valid(s)) return false;
    if (!zstl_in_rangef(s->block_size_m, 20.0f, 200.0f)) return false;
    if (!zstl_in_rangef(s->road_width_m, 6.0f, 40.0f)) return false;
    if (!zstl_in_rangef(s->sidewalk_width_m, 1.0f, 10.0f)) return false;
    if (!zstl_in_rangef(s->globe_spacing_m, 6.0f, 200.0f)) return false;
    if (!zstl_in_rangef(s->bollard_spacing_m, 4.0f, 200.0f)) return false;
    return s->intersection_lamp < ZSTL_LAMP_COUNT &&
           s->sidewalk_lamp < ZSTL_LAMP_COUNT &&
           s->bollard_lamp < ZSTL_LAMP_COUNT;
}

static enum zcontract_err zstl_place_block_corners(struct zstl_network *net,
                                                   const struct zstl_downtown_spec *s,
                                                   float bx, float bz,
                                                   uint8_t block_idx)
{
    float half = 0.5f * s->block_size_m;
    float inset = 0.35f * s->sidewalk_width_m;
    const float signs[4][2] = { { -1.0f, -1.0f }, { 1.0f, -1.0f }, { 1.0f, 1.0f }, { -1.0f, 1.0f } };
    const float yaws[4] = { -0.75f * ZSTL_PI, 0.75f * ZSTL_PI, 0.25f * ZSTL_PI, -0.25f * ZSTL_PI };

    for (int k = 0; k < 4; ++k) {
        float pos[3] = {
            bx + signs[k][0] * (half - inset),
            0.0f,
            bz + signs[k][1] * (half - inset)
        };
        enum zcontract_err err = zstl_network_add_pole(net, ZSTL_FIXTURE_COBRA_HEAD,
            s->intersection_lamp, pos, yaws[k], block_idx, true, NULL);
        if (err != ZCONTRACT_OK) return err;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err zstl_place_block_sidewalks(struct zstl_network *net,
                                                     const struct zstl_downtown_spec *s,
                                                     float bx, float bz,
                                                     uint8_t block_idx)
{
    float half = 0.5f * s->block_size_m;
    float edge_off = half - 0.35f * s->sidewalk_width_m;
    float usable = s->block_size_m - 12.0f;
    uint32_t globe_n = (uint32_t)(usable / s->globe_spacing_m);
    if (globe_n < 1u) globe_n = 1u;

    /* Heritage globes along North and South storefronts; bollards along East/West walkways. */
    for (uint32_t i = 0; i < globe_n; ++i) {
        float t = ((float)i + 0.5f) / (float)globe_n - 0.5f;
        float px = bx + t * usable;
        float pos_n[3] = { px, 0.0f, bz - edge_off };
        float pos_s[3] = { px, 0.0f, bz + edge_off };
        enum zcontract_err e1 = zstl_network_add_pole(net, ZSTL_FIXTURE_HERITAGE_GLOBE,
            s->sidewalk_lamp, pos_n, 0.0f, block_idx, false, NULL);
        if (e1 != ZCONTRACT_OK) return e1;
        enum zcontract_err e2 = zstl_network_add_pole(net, ZSTL_FIXTURE_HERITAGE_GLOBE,
            s->sidewalk_lamp, pos_s, ZSTL_PI, block_idx, false, NULL);
        if (e2 != ZCONTRACT_OK) return e2;
    }

    uint32_t bollard_n = (uint32_t)(usable / s->bollard_spacing_m);
    if (bollard_n < 1u) bollard_n = 1u;
    for (uint32_t i = 0; i < bollard_n; ++i) {
        float t = ((float)i + 0.5f) / (float)bollard_n - 0.5f;
        float pz = bz + t * usable;
        float pos_w[3] = { bx - edge_off, 0.0f, pz };
        float pos_e[3] = { bx + edge_off, 0.0f, pz };
        enum zcontract_err e1 = zstl_network_add_pole(net, ZSTL_FIXTURE_BOLLARD,
            s->bollard_lamp, pos_w, -0.5f * ZSTL_PI, block_idx, false, NULL);
        if (e1 != ZCONTRACT_OK) return e1;
        enum zcontract_err e2 = zstl_network_add_pole(net, ZSTL_FIXTURE_BOLLARD,
            s->bollard_lamp, pos_e, 0.5f * ZSTL_PI, block_idx, false, NULL);
        if (e2 != ZCONTRACT_OK) return e2;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zstl_network_generate_downtown(struct zstl_network *net,
                                                  const struct zstl_downtown_spec *spec)
{
    if (!net || !zstl_spec_valid(spec)) return ZCONTRACT_INVALID_ARG;

    struct zstl_network staged;
    (void)zstl_network_init(&staged);

    float pitch = spec->block_size_m + spec->road_width_m;
    float start_x = -0.5f * (float)(spec->grid_cols - 1u) * pitch;
    float start_z = -0.5f * (float)(spec->grid_rows - 1u) * pitch;

    uint8_t block_idx = 0;
    for (uint32_t r = 0; r < spec->grid_rows; ++r) {
        for (uint32_t c = 0; c < spec->grid_cols; ++c) {
            float bx = start_x + (float)c * pitch;
            float bz = start_z + (float)r * pitch;
            enum zcontract_err e1 = zstl_place_block_corners(&staged, spec, bx, bz, block_idx);
            if (e1 != ZCONTRACT_OK) return e1;
            enum zcontract_err e2 = zstl_place_block_sidewalks(&staged, spec, bx, bz, block_idx);
            if (e2 != ZCONTRACT_OK) return e2;
            block_idx++;
        }
    }
    *net = staged;
    return ZCONTRACT_OK;
}
