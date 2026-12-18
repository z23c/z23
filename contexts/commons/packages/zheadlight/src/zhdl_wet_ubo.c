/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zhdl_internal.h"
#include "zreflect/zreflect.h"
#include <math.h>
#include <string.h>

static const float ZHDL_PI_UBO = 3.14159265358979323846f;

static_assert(sizeof(struct zhdl_gpu_ubo) == ZHDL_UBO_FLOAT_COUNT * sizeof(float),
              "zhdl_gpu_ubo size must match ZHDL_UBO_FLOAT_COUNT floats");
static_assert((sizeof(struct zhdl_gpu_ubo) % 16) == 0,
              "zhdl_gpu_ubo must be std140 16-byte aligned");

enum zcontract_err zhdl_wet_asphalt_params(const struct zhdl_wet_asphalt_cfg *cfg,
                                           struct zhdl_wet_surface_params *out)
{
    if (!cfg || !out || !isfinite(cfg->water_ior) ||
        cfg->water_ior < 1.0f || cfg->water_ior > 3.0f) {
        return ZCONTRACT_INVALID_ARG;
    }
    float wet = zhdl_clampf(cfg->wetness, 0.0f, 1.0f);
    float snow = zhdl_clampf(cfg->snow_cover, 0.0f, 1.0f);
    float dry_r = zhdl_clampf(cfg->base_roughness, 0.04f, 1.0f);

    /* Water film smooths asphalt; overlying powder snow roughens it back up. */
    float wet_r = dry_r * (1.0f - 0.78f * wet) + 0.055f * wet;
    float eff_r = wet_r * (1.0f - snow) + 0.88f * snow;

    double f0_water = 0.02;
    if (!zref_dielectric(1.0, 1.0, (double)cfg->water_ior, &f0_water)) {
        return ZCONTRACT_INVALID_ARG;
    }
    float f0 = cfg->base_reflectance * (1.0f - wet) + (float)f0_water * wet;
    f0 = f0 * (1.0f - snow) + 0.032f * snow;

    /* Wet pores trap internal reflections, darkening diffuse asphalt albedo. */
    float darken_min = zhdl_clampf(cfg->wet_darken_min, 0.2f, 1.0f);
    float darken = 1.0f - (1.0f - darken_min) * wet * (1.0f - snow);

    out->wetness = wet;
    out->effective_roughness = zhdl_clampf(eff_r, 0.04f, 1.0f);
    out->f0_dielectric = zhdl_clampf(f0, 0.01f, 0.25f);
    out->albedo_darken = darken;
    return ZCONTRACT_OK;
}

enum zcontract_err zhdl_eval_wet_asphalt(const struct zhdl_wet_asphalt_cfg *cfg,
                                         struct zhdl_vec3 normal,
                                         struct zhdl_vec3 view_dir,
                                         struct zhdl_vec3 light_dir,
                                         struct zhdl_wet_surface_eval *out)
{
    if (!cfg || !out) return ZCONTRACT_INVALID_ARG;
    struct zhdl_wet_surface_params p;
    enum zcontract_err err = zhdl_wet_asphalt_params(cfg, &p);
    if (err != ZCONTRACT_OK) return err;

    struct zhdl_vec3 n = zhdl_vnorm(normal);
    struct zhdl_vec3 v = zhdl_vnorm(view_dir);
    struct zhdl_vec3 l = zhdl_vnorm(light_dir);
    struct zhdl_vec3 h = zhdl_vnorm(zhdl_vadd(v, l));

    float ndl = zhdl_clampf(zhdl_vdot(n, l), 0.0f, 1.0f);
    float ndv = zhdl_clampf(zhdl_vdot(n, v), 0.0f, 1.0f);
    float ndh = zhdl_clampf(zhdl_vdot(n, h), 0.0f, 1.0f);
    float vdh = zhdl_clampf(zhdl_vdot(v, h), 0.0f, 1.0f);

    /* Blend exact zreflect dielectric Fresnel (wet film) with Schlick grazing curve. */
    double f_exact = (double)p.f0_dielectric;
    (void)zref_dielectric((double)vdh, 1.0, (double)cfg->water_ior, &f_exact);
    float one_m = 1.0f - vdh;
    float p5 = one_m * one_m * one_m * one_m * one_m;
    float f_schlick = p.f0_dielectric + (1.0f - p.f0_dielectric) * p5;
    float fresnel = (float)f_exact * p.wetness + f_schlick * (1.0f - p.wetness);

    /* GGX normal distribution + Smith height-correlated geometric term. */
    float a = p.effective_roughness * p.effective_roughness;
    float a2 = a * a;
    float denom = ndh * ndh * (a2 - 1.0f) + 1.0f;
    float d_ggx = a2 / (ZHDL_PI_UBO * denom * denom + 1e-6f);
    float k = (p.effective_roughness + 1.0f);
    k = (k * k) * 0.125f;
    float gv = ndv / (ndv * (1.0f - k) + k + 1e-5f);
    float gl = ndl / (ndl * (1.0f - k) + k + 1e-5f);
    float spec = (d_ggx * gv * gl * fresnel) / (4.0f * ndv * ndl + 0.001f);

    out->fresnel = zhdl_clampf(fresnel, 0.0f, 1.0f);
    out->specular_lobe = ndl > 0.0f ? spec * ndl : 0.0f;
    out->diffuse_factor = p.albedo_darken * (1.0f - out->fresnel) * ndl / ZHDL_PI_UBO;
    out->effective_roughness = p.effective_roughness;
    return ZCONTRACT_OK;
}

enum zcontract_err zhdl_pack_ubo(const struct zhdl_rig_state *state,
                                 struct zhdl_gpu_ubo *out)
{
    if (!state || !out) return ZCONTRACT_INVALID_ARG;
    memset(out, 0, sizeof(*out));

    float rate = zhdl_clampf(state->snow.snowfall_rate, 0.0f, 8.0f);
    float sig_s = state->snow.scattering_coeff * rate;
    float sig_t = sig_s + state->snow.absorption_coeff * rate;

    for (int i = 0; i < ZHDL_HEADLIGHT_COUNT; ++i) {
        const struct zhdl_headlight_state *hl = &state->headlights[i];
        memcpy(out->headlight_view_proj[i], hl->shadow.view_proj, 16 * sizeof(float));
        out->headlight_pos_range[i][0] = hl->world_pos.x;
        out->headlight_pos_range[i][1] = hl->world_pos.y;
        out->headlight_pos_range[i][2] = hl->world_pos.z;
        out->headlight_pos_range[i][3] = hl->range_m;

        out->headlight_dir_inner[i][0] = hl->world_dir.x;
        out->headlight_dir_inner[i][1] = hl->world_dir.y;
        out->headlight_dir_inner[i][2] = hl->world_dir.z;
        out->headlight_dir_inner[i][3] = hl->cos_inner;

        out->headlight_color_outer[i][0] = hl->effective_color.r;
        out->headlight_color_outer[i][1] = hl->effective_color.g;
        out->headlight_color_outer[i][2] = hl->effective_color.b;
        out->headlight_color_outer[i][3] = hl->cos_outer;

        out->headlight_asym_params[i][0] = hl->cutoff_pitch_rad;
        out->headlight_asym_params[i][1] = hl->curb_kickup_slope;
        out->headlight_asym_params[i][2] = state->snow.hg_asymmetry_g;
        out->headlight_asym_params[i][3] = sig_s;
    }
    for (int i = 0; i < ZHDL_BEACON_COUNT; ++i) {
        const struct zhdl_beacon_state *bc = &state->beacons[i];
        out->beacon_pos_range[i][0] = bc->world_pos.x;
        out->beacon_pos_range[i][1] = bc->world_pos.y;
        out->beacon_pos_range[i][2] = bc->world_pos.z;
        out->beacon_pos_range[i][3] = bc->range_m;

        out->beacon_dir_phase[i][0] = bc->world_dir.x;
        out->beacon_dir_phase[i][1] = bc->world_dir.y;
        out->beacon_dir_phase[i][2] = bc->world_dir.z;
        out->beacon_dir_phase[i][3] = bc->flash_envelope;

        out->beacon_color_intensity[i][0] = bc->effective_color.r;
        out->beacon_color_intensity[i][1] = bc->effective_color.g;
        out->beacon_color_intensity[i][2] = bc->effective_color.b;
        out->beacon_color_intensity[i][3] = bc->peak_intensity;
    }

    out->wet_asphalt_params[0] = state->wet_params.wetness;
    out->wet_asphalt_params[1] = state->wet_params.effective_roughness;
    out->wet_asphalt_params[2] = state->wet_params.f0_dielectric;
    out->wet_asphalt_params[3] = state->wet_params.albedo_darken;

    out->fog_vol_params[0] = sig_s;
    out->fog_vol_params[1] = sig_t;
    out->fog_vol_params[2] = state->snow.hg_asymmetry_g;
    out->fog_vol_params[3] = state->time_sec;
    return ZCONTRACT_OK;
}

enum zcontract_err zhdl_pack_ubo_floats(const struct zhdl_rig_state *state,
                                        float *out_floats,
                                        size_t float_cap,
                                        size_t *out_written)
{
    if (!state || !out_floats || !out_written) return ZCONTRACT_INVALID_ARG;
    if (float_cap < ZHDL_UBO_FLOAT_COUNT) return ZCONTRACT_CAPACITY;
    struct zhdl_gpu_ubo ubo;
    enum zcontract_err err = zhdl_pack_ubo(state, &ubo);
    if (err != ZCONTRACT_OK) return err;
    memcpy(out_floats, &ubo, sizeof(ubo));
    *out_written = ZHDL_UBO_FLOAT_COUNT;
    return ZCONTRACT_OK;
}

uint64_t zhdl_ubo_digest(const struct zhdl_gpu_ubo *ubo)
{
    if (!ubo) return 0;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    float flat[ZHDL_UBO_FLOAT_COUNT];
    memcpy(flat, ubo, sizeof(flat));
    for (size_t i = 0; i < ZHDL_UBO_FLOAT_COUNT; ++i) {
        int64_t q = (int64_t)llround((double)flat[i] * 10000.0);
        uint8_t le[8];
        for (int b = 0; b < 8; ++b) le[b] = (uint8_t)((uint64_t)q >> (8 * b));
        (void)zcontract_digest_update(&d, le, sizeof(le));
    }
    return zcontract_digest_finish(&d);
}
