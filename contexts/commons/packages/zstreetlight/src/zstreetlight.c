/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zstl_internal.h"

float zstl_clampf(float v, float lo, float hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

bool zstl_in_rangef(float v, float lo, float hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

bool zstl_vec3_finite(const float v[3])
{
    return v && isfinite(v[0]) && isfinite(v[1]) && isfinite(v[2]);
}

bool zstl_weather_valid(const struct zstl_weather_opt *w)
{
    if (!w) return false;
    if (!zstl_in_rangef(w->snowfall_density, 0.0f, 1.0f)) return false;
    if (!zstl_in_rangef(w->fog_density, 0.0f, 1.0f)) return false;
    if (!zstl_in_rangef(w->road_wetness, 0.0f, 1.0f)) return false;
    if (!zstl_in_rangef(w->road_roughness, 0.02f, 1.0f)) return false;
    return zstl_in_rangef(w->night_factor, 0.0f, 1.0f);
}

static bool zstl_pole_optics_valid(const struct zstl_pole *p)
{
    if (!isfinite(p->intensity_cd) || p->intensity_cd < 0.0f) return false;
    if (!isfinite(p->range_m) || p->range_m <= 0.0f) return false;
    if (!isfinite(p->halo_radius_m) || p->halo_radius_m < 0.0f) return false;
    if (!isfinite(p->halo_mie_g) || p->halo_mie_g <= -1.0f || p->halo_mie_g >= 1.0f) {
        return false;
    }
    if (!zstl_in_rangef(p->cos_inner, -1.0f, 1.0f)) return false;
    if (!zstl_in_rangef(p->cos_outer, -1.0f, 1.0f)) return false;
    return p->cos_inner >= p->cos_outer;
}

bool zstl_pole_valid(const struct zstl_pole *p)
{
    if (!p) return false;
    if (p->type >= ZSTL_FIXTURE_COUNT || p->spectrum >= ZSTL_LAMP_COUNT) return false;
    if (!zstl_vec3_finite(p->pole_pos) || !zstl_vec3_finite(p->lamp_pos)) return false;
    if (!zstl_vec3_finite(p->aim_dir) || !zstl_vec3_finite(p->color_rgb)) return false;
    return zstl_pole_optics_valid(p);
}

enum zcontract_err zstl_spectrum_rgb(enum zstl_lamp_spectrum spectrum,
                                     float out_rgb[3],
                                     float *out_kelvin)
{
    static const float k_rgb[ZSTL_LAMP_COUNT][3] = {
        { 1.00f, 0.56f, 0.18f }, /* HPS 2200K warm sodium amber */
        { 1.00f, 0.66f, 0.30f }, /* Heritage 2400K warm tungsten/gas */
        { 1.00f, 0.78f, 0.52f }, /* Warm LED 3000K */
        { 0.96f, 0.92f, 0.88f }  /* Neutral LED 4000K */
    };
    static const float k_kelvin[ZSTL_LAMP_COUNT] = { 2200.0f, 2400.0f, 3000.0f, 4000.0f };

    if (spectrum >= ZSTL_LAMP_COUNT || !out_rgb) return ZCONTRACT_INVALID_ARG;
    out_rgb[0] = k_rgb[spectrum][0];
    out_rgb[1] = k_rgb[spectrum][1];
    out_rgb[2] = k_rgb[spectrum][2];
    if (out_kelvin) *out_kelvin = k_kelvin[spectrum];
    return ZCONTRACT_OK;
}

enum zcontract_err zstl_fixture_preset_get(enum zstl_fixture_type type,
                                           enum zstl_lamp_spectrum spectrum,
                                           struct zstl_fixture_preset *out)
{
    if (type >= ZSTL_FIXTURE_COUNT || spectrum >= ZSTL_LAMP_COUNT || !out) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zstl_fixture_preset p;
    memset(&p, 0, sizeof(p));
    p.type = type;
    p.spectrum = spectrum;
    (void)zstl_spectrum_rgb(spectrum, p.color_rgb, &p.kelvin);

    if (type == ZSTL_FIXTURE_COBRA_HEAD) {
        p.mount_height_m = 9.5f;
        p.arm_reach_m = 2.4f;
        p.intensity_cd = 2800.0f;
        p.range_m = 32.0f;
        p.inner_cone_deg = 38.0f;
        p.outer_cone_deg = 68.0f;
        p.halo_radius_m = 2.6f;
        p.halo_mie_g = 0.74f;
    } else if (type == ZSTL_FIXTURE_HERITAGE_GLOBE) {
        p.mount_height_m = 4.4f;
        p.arm_reach_m = 0.35f;
        p.intensity_cd = 1150.0f;
        p.range_m = 18.0f;
        p.inner_cone_deg = 55.0f;
        p.outer_cone_deg = 85.0f;
        p.halo_radius_m = 1.8f;
        p.halo_mie_g = 0.68f;
    } else {
        p.mount_height_m = 1.05f;
        p.arm_reach_m = 0.0f;
        p.intensity_cd = 240.0f;
        p.range_m = 7.5f;
        p.inner_cone_deg = 42.0f;
        p.outer_cone_deg = 78.0f;
        p.halo_radius_m = 0.75f;
        p.halo_mie_g = 0.62f;
    }
    *out = p;
    return ZCONTRACT_OK;
}

enum zcontract_err zstl_default_downtown_spec(struct zstl_downtown_spec *out)
{
    if (!out) return ZCONTRACT_INVALID_ARG;
    out->grid_cols = 2u;
    out->grid_rows = 2u;
    out->block_size_m = 56.0f;
    out->road_width_m = 14.0f;
    out->sidewalk_width_m = 3.5f;
    out->globe_spacing_m = 18.0f;
    out->bollard_spacing_m = 14.0f;
    out->intersection_lamp = ZSTL_LAMP_HPS_2200K;
    out->sidewalk_lamp = ZSTL_LAMP_HERITAGE_2400K;
    out->bollard_lamp = ZSTL_LAMP_LED_3000K;
    return ZCONTRACT_OK;
}

enum zcontract_err zstl_network_init(struct zstl_network *net)
{
    if (!net) return ZCONTRACT_INVALID_ARG;
    memset(net, 0, sizeof(*net));
    return ZCONTRACT_OK;
}

enum zcontract_err zstl_network_add_pole(struct zstl_network *net,
                                         enum zstl_fixture_type type,
                                         enum zstl_lamp_spectrum spectrum,
                                         const float pole_pos[3],
                                         float yaw_rad,
                                         uint8_t block_index,
                                         bool is_intersection,
                                         uint32_t *out_id)
{
    if (!net || !zstl_vec3_finite(pole_pos) || !isfinite(yaw_rad)) {
        return ZCONTRACT_INVALID_ARG;
    }
    if (net->count >= ZSTL_MAX_LIGHTS) return ZCONTRACT_CAPACITY;

    struct zstl_fixture_preset preset;
    enum zcontract_err err = zstl_fixture_preset_get(type, spectrum, &preset);
    if (err != ZCONTRACT_OK) return err;

    struct zstl_pole *p = &net->poles[net->count];
    memset(p, 0, sizeof(*p));
    p->id = net->count + 1u;
    p->type = type;
    p->spectrum = spectrum;
    p->pole_pos[0] = pole_pos[0];
    p->pole_pos[1] = pole_pos[1];
    p->pole_pos[2] = pole_pos[2];

    float arm_dx = sinf(yaw_rad) * preset.arm_reach_m;
    float arm_dz = -cosf(yaw_rad) * preset.arm_reach_m;
    p->lamp_pos[0] = pole_pos[0] + arm_dx;
    p->lamp_pos[1] = pole_pos[1] + preset.mount_height_m;
    p->lamp_pos[2] = pole_pos[2] + arm_dz;

    /* Slight outward tilt for cobra-heads, straight down for globes/bollards. */
    float tilt = (type == ZSTL_FIXTURE_COBRA_HEAD) ? 0.14f : 0.0f;
    float ay = -cosf(tilt);
    float ah = sinf(tilt);
    p->aim_dir[0] = sinf(yaw_rad) * ah;
    p->aim_dir[1] = ay;
    p->aim_dir[2] = -cosf(yaw_rad) * ah;

    p->color_rgb[0] = preset.color_rgb[0];
    p->color_rgb[1] = preset.color_rgb[1];
    p->color_rgb[2] = preset.color_rgb[2];
    p->intensity_cd = preset.intensity_cd;
    p->range_m = preset.range_m;
    p->cos_inner = cosf(preset.inner_cone_deg * (ZSTL_PI / 180.0f));
    p->cos_outer = cosf(preset.outer_cone_deg * (ZSTL_PI / 180.0f));
    p->halo_radius_m = preset.halo_radius_m;
    p->halo_mie_g = preset.halo_mie_g;
    p->block_index = block_index;
    p->active = 1u;
    p->is_intersection = is_intersection ? 1u : 0u;

    net->count++;
    net->active_count++;
    if (out_id) *out_id = p->id;
    return ZCONTRACT_OK;
}

enum zcontract_err zstl_network_set_active(struct zstl_network *net,
                                           uint32_t id,
                                           bool active)
{
    if (!net || net->count > ZSTL_MAX_LIGHTS || id == 0u || id > net->count) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zstl_pole *p = &net->poles[id - 1u];
    uint8_t next = active ? 1u : 0u;
    if (p->active != next) {
        p->active = next;
        if (next) net->active_count++;
        else if (net->active_count > 0u) net->active_count--;
    }
    return ZCONTRACT_OK;
}

static void zstl_digest_i64(struct zcontract_digest *d, int64_t v)
{
    uint8_t b[8];
    uint64_t u = (uint64_t)v;
    for (int i = 0; i < 8; ++i) b[i] = (uint8_t)((u >> (i * 8)) & 0xFFu);
    (void)zcontract_digest_update(d, b, sizeof(b));
}

static void zstl_digest_f(struct zcontract_digest *d, float v)
{
    if (!isfinite(v)) {
        zstl_digest_i64(d, 0);
        return;
    }
    double scaled = (double)v * ZSTL_QUANT_SCALE;
    const double limit = 4.0e15;
    if (scaled > limit) scaled = limit;
    if (scaled < -limit) scaled = -limit;
    zstl_digest_i64(d, (int64_t)llround(scaled));
}

enum zcontract_err zstl_network_digest(const struct zstl_network *net,
                                       uint64_t *out_digest)
{
    if (!net || !out_digest || net->count > ZSTL_MAX_LIGHTS) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    zstl_digest_i64(&d, (int64_t)net->count);
    zstl_digest_i64(&d, (int64_t)net->active_count);
    for (uint32_t i = 0; i < net->count; ++i) {
        const struct zstl_pole *p = &net->poles[i];
        zstl_digest_i64(&d, (int64_t)p->id);
        zstl_digest_i64(&d, (int64_t)p->type);
        zstl_digest_i64(&d, (int64_t)p->spectrum);
        zstl_digest_i64(&d, (int64_t)p->active);
        zstl_digest_f(&d, p->lamp_pos[0]);
        zstl_digest_f(&d, p->lamp_pos[1]);
        zstl_digest_f(&d, p->lamp_pos[2]);
        zstl_digest_f(&d, p->intensity_cd);
        zstl_digest_f(&d, p->range_m);
        zstl_digest_f(&d, p->cos_outer);
    }
    *out_digest = zcontract_digest_finish(&d);
    return ZCONTRACT_OK;
}

const char *zstl_fixture_name(enum zstl_fixture_type type)
{
    static const char *const k_names[ZSTL_FIXTURE_COUNT] = {
        "cobra_head", "heritage_globe", "bollard"
    };
    if (type >= ZSTL_FIXTURE_COUNT) return "unknown";
    return k_names[type];
}
