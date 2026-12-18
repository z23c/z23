/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zstf_internal.h"

float zstf_clampf(float v, float lo, float hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

bool zstf_vec3_finite(const float v[3])
{
    return v && isfinite(v[0]) && isfinite(v[1]) && isfinite(v[2]);
}

const char *zstf_shop_type_name(enum zstf_shop_type type)
{
    static const char *const k_names[ZSTF_SHOP_COUNT] = {
        "bakery", "cafe", "bookshop", "hardware", "pharmacy", "civic_lobby"
    };
    if (type >= ZSTF_SHOP_COUNT) return "unknown";
    return k_names[type];
}

static void zstf_configure_window(enum zstf_shop_type type, float facade_w,
                                  struct zstf_window_box *w)
{
    static const float k_depth[ZSTF_SHOP_COUNT] = { 3.2f, 4.0f, 3.6f, 4.5f, 3.8f, 6.0f };
    static const float k_lux[ZSTF_SHOP_COUNT] = { 420.0f, 310.0f, 360.0f, 520.0f, 640.0f, 480.0f };
    static const float k_rgb[ZSTF_SHOP_COUNT][3] = {
        { 1.00f, 0.74f, 0.42f },
        { 1.00f, 0.68f, 0.36f },
        { 0.96f, 0.76f, 0.48f },
        { 0.96f, 0.92f, 0.82f },
        { 0.88f, 0.96f, 0.94f },
        { 0.98f, 0.88f, 0.66f }
    };
    w->width_m = zstf_clampf(facade_w * 0.72f, 2.0f, 16.0f);
    w->height_m = (type == ZSTF_SHOP_CIVIC_LOBBY) ? 3.4f : 2.5f;
    w->sill_height_m = (type == ZSTF_SHOP_CIVIC_LOBBY) ? 0.35f : 0.65f;
    w->interior_depth_m = k_depth[type];
    w->bay_count = (facade_w >= 9.0f) ? 3u : 2u;
    w->interior_lux = k_lux[type];
    w->mullion_width_m = 0.08f;
    for (int i = 0; i < 3; ++i) w->interior_rgb[i] = k_rgb[type][i];
}

static void zstf_configure_sign_and_awning(enum zstf_shop_type type,
                                           float facade_w, float snow_depth_m,
                                           struct zstf_signage *sign,
                                           struct zstf_awning *awn,
                                           const struct zstf_materials *mats)
{
    static const enum zstf_sign_style k_style[ZSTF_SHOP_COUNT] = {
        ZSTF_SIGN_NEON_TUBE, ZSTF_SIGN_NEON_TUBE, ZSTF_SIGN_BACKLIT_BOX,
        ZSTF_SIGN_NEON_TUBE, ZSTF_SIGN_BACKLIT_BOX, ZSTF_SIGN_HALO_CHANNEL
    };
    static const float k_nits[ZSTF_SHOP_COUNT] = { 180.0f, 220.0f, 140.0f, 210.0f, 260.0f, 160.0f };
    sign->style = k_style[type];
    sign->width_m = zstf_clampf(facade_w * 0.58f, 1.8f, 9.0f);
    sign->height_m = (type == ZSTF_SHOP_CIVIC_LOBBY) ? 0.85f : 0.65f;
    sign->mount_y_m = (type == ZSTF_SHOP_CIVIC_LOBBY) ? 4.3f : 3.7f;
    sign->emissive_nits = k_nits[type];
    sign->pulse_hz = (sign->style == ZSTF_SIGN_NEON_TUBE) ? 0.5f : 0.0f;
    for (int i = 0; i < 3; ++i) sign->color_rgb[i] = mats->emissive_sign.emissive[i];

    awn->present = (type != ZSTF_SHOP_CIVIC_LOBBY);
    awn->width_m = zstf_clampf(facade_w * 0.84f, 2.4f, 18.0f);
    awn->projection_m = awn->present ? 1.45f : 0.0f;
    awn->pitch_deg = awn->present ? 24.0f : 0.0f;
    awn->mount_y_m = 3.25f;
    awn->snow_depth_m = awn->present ? zstf_clampf(snow_depth_m * 0.70f, 0.0f, 0.40f) : 0.0f;
    awn->snow_coverage = awn->present ? zstf_clampf(snow_depth_m / 0.12f, 0.0f, 1.0f) : 0.0f;
    for (int i = 0; i < 3; ++i) awn->fabric_rgb[i] = mats->awning.base_color[i];
}

static bool zstf_in_rangef(float v, float lo, float hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

static enum zcontract_err zstf_build_all_materials(enum zstf_shop_type type,
                                                   float snow_f,
                                                   struct zstf_materials *mats)
{
    zmat_pbr *dst[ZSTF_MAT_ROLE_COUNT] = {
        &mats->glass, &mats->brick, &mats->emissive_sign,
        &mats->awning, &mats->snow_cap, &mats->interior_wall
    };
    for (uint32_t r = 0; r < ZSTF_MAT_ROLE_COUNT; ++r) {
        enum zcontract_err err = zstf_material_preset(type, (enum zstf_material_role)r,
                                                      snow_f, dst[r]);
        if (err != ZCONTRACT_OK) return err;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zstf_storefront_build(enum zstf_shop_type type,
                                         uint32_t id,
                                         const float origin[3],
                                         float yaw_rad,
                                         float facade_width_m,
                                         float snow_depth_m,
                                         struct zstf_storefront *out)
{
    if (type >= ZSTF_SHOP_COUNT || !zstf_vec3_finite(origin) || !isfinite(yaw_rad) || !out) {
        return ZCONTRACT_INVALID_ARG;
    }
    if (!zstf_in_rangef(facade_width_m, 3.5f, 24.0f) ||
        !zstf_in_rangef(snow_depth_m, 0.0f, 2.0f)) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zstf_storefront sf;
    memset(&sf, 0, sizeof(sf));
    sf.id = id;
    sf.type = type;
    sf.origin[0] = origin[0];
    sf.origin[1] = origin[1];
    sf.origin[2] = origin[2];
    sf.yaw_rad = yaw_rad;
    sf.facade_width_m = facade_width_m;
    sf.facade_height_m = (type == ZSTF_SHOP_CIVIC_LOBBY) ? 5.6f : 4.5f;

    float snow_f = zstf_clampf(snow_depth_m / 0.25f, 0.0f, 1.0f);
    enum zcontract_err err = zstf_build_all_materials(type, snow_f, &sf.materials);
    if (err != ZCONTRACT_OK) return err;

    zstf_configure_window(type, facade_width_m, &sf.window);
    zstf_configure_sign_and_awning(type, facade_width_m, snow_depth_m,
                                   &sf.sign, &sf.awning, &sf.materials);
    *out = sf;
    return ZCONTRACT_OK;
}

enum zcontract_err zstf_block_row_init(struct zstf_block_row *row)
{
    if (!row) return ZCONTRACT_INVALID_ARG;
    memset(row, 0, sizeof(*row));
    return ZCONTRACT_OK;
}

static bool zstf_row_args_valid(const struct zstf_block_row *row,
                                const float start_pos[3],
                                float yaw_rad,
                                float block_length_m,
                                float snow_depth_m)
{
    if (!row || !zstf_vec3_finite(start_pos) || !isfinite(yaw_rad)) return false;
    return zstf_in_rangef(block_length_m, 6.0f, 300.0f) &&
           zstf_in_rangef(snow_depth_m, 0.0f, 2.0f);
}

enum zcontract_err zstf_block_row_generate(struct zstf_block_row *row,
                                           const float start_pos[3],
                                           float yaw_rad,
                                           float block_length_m,
                                           float snow_depth_m,
                                           uint32_t seed)
{
    if (!zstf_row_args_valid(row, start_pos, yaw_rad, block_length_m, snow_depth_m)) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zstf_block_row staged;
    (void)zstf_block_row_init(&staged);

    float dir_x = cosf(yaw_rad);
    float dir_z = sinf(yaw_rad);
    float cursor = 0.0f;
    uint32_t state = seed ^ 0x9E3779B9u;

    while (cursor + 5.5f <= block_length_m && staged.count < ZSTF_MAX_STOREFRONTS) {
        state = state * 1664525u + 1013904223u;
        enum zstf_shop_type shop = (enum zstf_shop_type)((staged.count + (state >> 24)) % ZSTF_SHOP_COUNT);
        float w = (shop == ZSTF_SHOP_CIVIC_LOBBY) ? 10.0f : (6.5f + (float)((state >> 16) & 3u));
        if (cursor + w > block_length_m) w = block_length_m - cursor;
        if (w < 4.0f) break;

        float center = cursor + 0.5f * w;
        float pos[3] = {
            start_pos[0] + dir_x * center,
            start_pos[1],
            start_pos[2] + dir_z * center
        };
        enum zcontract_err err = zstf_storefront_build(shop, staged.count + 1u, pos,
            yaw_rad, w, snow_depth_m, &staged.shops[staged.count]);
        if (err != ZCONTRACT_OK) return err;
        staged.count++;
        cursor += w;
    }
    *row = staged;
    return ZCONTRACT_OK;
}

static void zstf_digest_i64(struct zcontract_digest *d, int64_t v)
{
    uint8_t b[8];
    uint64_t u = (uint64_t)v;
    for (int i = 0; i < 8; ++i) b[i] = (uint8_t)((u >> (i * 8)) & 0xFFu);
    (void)zcontract_digest_update(d, b, sizeof(b));
}

static void zstf_digest_f(struct zcontract_digest *d, float v)
{
    if (!isfinite(v)) {
        zstf_digest_i64(d, 0);
        return;
    }
    double scaled = (double)v * ZSTF_QUANT_SCALE;
    const double limit = 4.0e15;
    if (scaled > limit) scaled = limit;
    if (scaled < -limit) scaled = -limit;
    zstf_digest_i64(d, (int64_t)llround(scaled));
}

static void zstf_digest_one(struct zcontract_digest *d, const struct zstf_storefront *sf)
{
    zstf_digest_i64(d, (int64_t)sf->id);
    zstf_digest_i64(d, (int64_t)sf->type);
    zstf_digest_f(d, sf->origin[0]);
    zstf_digest_f(d, sf->origin[1]);
    zstf_digest_f(d, sf->origin[2]);
    zstf_digest_f(d, sf->facade_width_m);
    zstf_digest_f(d, sf->window.interior_depth_m);
    zstf_digest_f(d, sf->window.interior_lux);
    zstf_digest_f(d, sf->sign.emissive_nits);
    zstf_digest_f(d, sf->awning.snow_depth_m);
    zstf_digest_f(d, sf->materials.brick.base_color[0]);
    zstf_digest_f(d, sf->materials.emissive_sign.emissive[1]);
}

enum zcontract_err zstf_storefront_digest(const struct zstf_storefront *sf,
                                          uint64_t *out_digest)
{
    if (!sf || !out_digest) return ZCONTRACT_INVALID_ARG;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    zstf_digest_one(&d, sf);
    *out_digest = zcontract_digest_finish(&d);
    return ZCONTRACT_OK;
}

enum zcontract_err zstf_block_row_digest(const struct zstf_block_row *row,
                                         uint64_t *out_digest)
{
    if (!row || !out_digest || row->count > ZSTF_MAX_STOREFRONTS) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    zstf_digest_i64(&d, (int64_t)row->count);
    for (uint32_t i = 0; i < row->count; ++i) {
        zstf_digest_one(&d, &row->shops[i]);
    }
    *out_digest = zcontract_digest_finish(&d);
    return ZCONTRACT_OK;
}
