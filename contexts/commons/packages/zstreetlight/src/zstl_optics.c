/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zstl_internal.h"

enum zcontract_err zstl_eval_halo(const struct zstl_pole *pole,
                                  const struct zstl_weather_opt *weather,
                                  struct zstl_halo_params *out)
{
    if (!zstl_pole_valid(pole) || !zstl_weather_valid(weather) || !out) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zstl_halo_params h;
    memset(&h, 0, sizeof(h));
    float media = zstl_clampf(0.65f * weather->snowfall_density + 0.55f * weather->fog_density,
                              0.0f, 1.0f);
    h.halo_radius_m = pole->halo_radius_m * (1.0f + 0.85f * media);
    h.mie_anisotropy_g = zstl_clampf(pole->halo_mie_g + 0.12f * weather->snowfall_density,
                                     0.20f, 0.92f);
    h.extinction_coeff = 0.004f + 0.045f * weather->snowfall_density + 0.030f * weather->fog_density;
    float lum_scale = (pole->intensity_cd / 1000.0f) * weather->night_factor;
    h.halo_intensity = pole->active ? (lum_scale * (0.12f + 0.88f * media)) : 0.0f;
    /* Snowflakes slightly desaturate warm sodium scatter toward crisp ice-white. */
    float snow_mix = 0.18f * weather->snowfall_density;
    for (int i = 0; i < 3; ++i) {
        h.scatter_rgb[i] = pole->color_rgb[i] * (1.0f - snow_mix) + snow_mix;
    }
    *out = h;
    return ZCONTRACT_OK;
}

enum zcontract_err zstl_eval_wet_streak(const struct zstl_pole *pole,
                                        const float camera_pos[3],
                                        const struct zstl_weather_opt *weather,
                                        struct zstl_wet_streak *out)
{
    if (!zstl_pole_valid(pole) || !zstl_vec3_finite(camera_pos) ||
        !zstl_weather_valid(weather) || !out) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zstl_wet_streak s;
    memset(&s, 0, sizeof(s));
    if (!pole->active || weather->road_wetness <= 0.01f) {
        *out = s;
        return ZCONTRACT_OK;
    }
    double dx = (double)pole->lamp_pos[0] - (double)camera_pos[0];
    double dz = (double)pole->lamp_pos[2] - (double)camera_pos[2];
    double horiz_d = hypot(dx, dz);
    float horiz_dist = (horiz_d > 1.0e6) ? 1.0e6f : (float)horiz_d;
    float cam_h = zstl_clampf(camera_pos[1], 0.2f, 1.0e4f);
    float lamp_h = zstl_clampf(pole->lamp_pos[1], 0.2f, 1.0e4f);
    float denom = horiz_dist + cam_h + lamp_h + 0.5f;
    float grazing = zstl_clampf(horiz_dist / denom, 0.0f, 1.0f);
    /* Schlick Fresnel grazing boost on wet asphalt. */
    float fresnel = 0.04f + 0.96f * powf(grazing, 4.0f);
    float smooth = 1.0f - zstl_clampf(weather->road_roughness, 0.02f, 1.0f);

    s.fresnel_boost = fresnel;
    s.streak_length_m = (1.8f + 0.35f * lamp_h) * (0.6f + 1.4f * grazing) *
                        (0.4f + 0.6f * weather->road_wetness);
    s.streak_width_m = 0.35f + 1.8f * weather->road_roughness;
    s.streak_intensity = weather->road_wetness * weather->night_factor *
                         (0.35f + 0.65f * smooth) * fresnel *
                         (pole->intensity_cd / 1200.0f);
    for (int i = 0; i < 3; ++i) {
        s.tint_rgb[i] = pole->color_rgb[i];
    }
    *out = s;
    return ZCONTRACT_OK;
}

struct zstl_candidate {
    uint32_t index;
    float dist2;
};

static void zstl_insert_candidate(struct zstl_candidate *list,
                                  uint32_t *count,
                                  uint32_t max_k,
                                  uint32_t index,
                                  float dist2)
{
    uint32_t pos = *count;
    if (pos == max_k) {
        if (dist2 > list[max_k - 1u].dist2) return;
        if (dist2 == list[max_k - 1u].dist2 && index >= list[max_k - 1u].index) return;
        pos = max_k - 1u;
    } else {
        (*count)++;
    }
    while (pos > 0u) {
        float prev_d = list[pos - 1u].dist2;
        uint32_t prev_i = list[pos - 1u].index;
        if (prev_d < dist2 || (prev_d == dist2 && prev_i < index)) break;
        list[pos] = list[pos - 1u];
        pos--;
    }
    list[pos].index = index;
    list[pos].dist2 = dist2;
}

static bool zstl_query_args_valid(const struct zstl_network *net,
                                  const float query_pos[3],
                                  const float camera_pos[3],
                                  float radius_m,
                                  const struct zstl_weather_opt *weather,
                                  uint32_t max_k,
                                  const struct zstl_gpu_light *out_lights,
                                  const uint32_t *out_count)
{
    if (!net || net->count > ZSTL_MAX_LIGHTS) return false;
    if (!zstl_vec3_finite(query_pos) || !zstl_vec3_finite(camera_pos)) return false;
    if (!isfinite(radius_m) || radius_m <= 0.0f || !zstl_weather_valid(weather)) return false;
    return max_k > 0u && max_k <= ZSTL_MAX_QUERY_K && out_lights != NULL && out_count != NULL;
}

static void zstl_pack_gpu_light(const struct zstl_pole *p,
                                const struct zstl_weather_opt *weather,
                                const struct zstl_halo_params *halo,
                                const struct zstl_wet_streak *streak,
                                struct zstl_gpu_light *g)
{
    g->pos_range[0] = p->lamp_pos[0];
    g->pos_range[1] = p->lamp_pos[1];
    g->pos_range[2] = p->lamp_pos[2];
    g->pos_range[3] = p->range_m;
    g->dir_cos_outer[0] = p->aim_dir[0];
    g->dir_cos_outer[1] = p->aim_dir[1];
    g->dir_cos_outer[2] = p->aim_dir[2];
    g->dir_cos_outer[3] = p->cos_outer;
    g->color_intensity[0] = p->color_rgb[0];
    g->color_intensity[1] = p->color_rgb[1];
    g->color_intensity[2] = p->color_rgb[2];
    g->color_intensity[3] = p->intensity_cd * weather->night_factor;
    g->halo_streak[0] = halo->halo_radius_m;
    g->halo_streak[1] = halo->halo_intensity;
    g->halo_streak[2] = streak->streak_intensity;
    g->halo_streak[3] = p->cos_inner;
}

enum zcontract_err zstl_query_nearest_gpu(const struct zstl_network *net,
                                          const float query_pos[3],
                                          const float camera_pos[3],
                                          float radius_m,
                                          const struct zstl_weather_opt *weather,
                                          uint32_t max_k,
                                          struct zstl_gpu_light *out_lights,
                                          uint32_t *out_count)
{
    if (!zstl_query_args_valid(net, query_pos, camera_pos, radius_m,
                               weather, max_k, out_lights, out_count)) {
        return ZCONTRACT_INVALID_ARG;
    }

    struct zstl_candidate best[ZSTL_MAX_QUERY_K];
    uint32_t found = 0;
    float r2 = radius_m * radius_m;

    for (uint32_t i = 0; i < net->count; ++i) {
        const struct zstl_pole *p = &net->poles[i];
        if (!p->active) continue;
        float dx = p->lamp_pos[0] - query_pos[0];
        float dy = p->lamp_pos[1] - query_pos[1];
        float dz = p->lamp_pos[2] - query_pos[2];
        float d2 = dx * dx + dy * dy + dz * dz;
        if (d2 > r2) continue;
        zstl_insert_candidate(best, &found, max_k, i, d2);
    }

    struct zstl_gpu_light staged[ZSTL_MAX_QUERY_K];
    for (uint32_t k = 0; k < found; ++k) {
        const struct zstl_pole *p = &net->poles[best[k].index];
        struct zstl_halo_params halo = { 0 };
        struct zstl_wet_streak streak = { 0 };
        enum zcontract_err e1 = zstl_eval_halo(p, weather, &halo);
        if (e1 != ZCONTRACT_OK) return e1;
        enum zcontract_err e2 = zstl_eval_wet_streak(p, camera_pos, weather, &streak);
        if (e2 != ZCONTRACT_OK) return e2;
        zstl_pack_gpu_light(p, weather, &halo, &streak, &staged[k]);
    }

    if (found > 0u) {
        memcpy(out_lights, staged, (size_t)found * sizeof(struct zstl_gpu_light));
    }
    *out_count = found;
    return ZCONTRACT_OK;
}
