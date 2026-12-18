/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "zstreetlight/zstreetlight.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static void test_presets_and_spectra(void)
{
    float rgb[3] = { 0 };
    float kelvin = 0.0f;
    assert(zstl_spectrum_rgb(ZSTL_LAMP_HPS_2200K, rgb, &kelvin) == ZCONTRACT_OK);
    assert(kelvin == 2200.0f);
    assert(rgb[0] > rgb[1] && rgb[1] > rgb[2]);

    struct zstl_fixture_preset cobra, globe, bollard;
    assert(zstl_fixture_preset_get(ZSTL_FIXTURE_COBRA_HEAD, ZSTL_LAMP_HPS_2200K, &cobra) == ZCONTRACT_OK);
    assert(zstl_fixture_preset_get(ZSTL_FIXTURE_HERITAGE_GLOBE, ZSTL_LAMP_HERITAGE_2400K, &globe) == ZCONTRACT_OK);
    assert(zstl_fixture_preset_get(ZSTL_FIXTURE_BOLLARD, ZSTL_LAMP_LED_3000K, &bollard) == ZCONTRACT_OK);
    assert(cobra.mount_height_m > globe.mount_height_m);
    assert(globe.mount_height_m > bollard.mount_height_m);
    assert(cobra.intensity_cd > globe.intensity_cd);
    assert(cobra.inner_cone_deg < cobra.outer_cone_deg);
    assert(zstl_fixture_preset_get(ZSTL_FIXTURE_COUNT, ZSTL_LAMP_HPS_2200K, &cobra) == ZCONTRACT_INVALID_ARG);
}

static void test_four_block_network_and_query(void)
{
    struct zstl_downtown_spec spec;
    struct zstl_network net;
    assert(zstl_default_downtown_spec(&spec) == ZCONTRACT_OK);
    assert(zstl_network_generate_downtown(&net, &spec) == ZCONTRACT_OK);
    assert(net.count >= 40u && net.count <= ZSTL_MAX_LIGHTS);
    assert(net.active_count == net.count);

    uint32_t n_cobra = 0, n_globe = 0, n_bollard = 0;
    for (uint32_t i = 0; i < net.count; ++i) {
        if (net.poles[i].type == ZSTL_FIXTURE_COBRA_HEAD) n_cobra++;
        else if (net.poles[i].type == ZSTL_FIXTURE_HERITAGE_GLOBE) n_globe++;
        else if (net.poles[i].type == ZSTL_FIXTURE_BOLLARD) n_bollard++;
    }
    assert(n_cobra == 16u);
    assert(n_globe > 0u && n_bollard > 0u);

    const float qpos[3] = { 0.0f, 1.5f, 0.0f };
    const float cpos[3] = { 0.0f, 2.2f, 15.0f };
    const struct zstl_weather_opt w_wet = { 0.8f, 0.4f, 0.9f, 0.12f, 1.0f };
    const struct zstl_weather_opt w_dry = { 0.0f, 0.0f, 0.0f, 0.80f, 1.0f };

    struct zstl_halo_params h_snow, h_clear;
    assert(zstl_eval_halo(&net.poles[0], &w_wet, &h_snow) == ZCONTRACT_OK);
    assert(zstl_eval_halo(&net.poles[0], &w_dry, &h_clear) == ZCONTRACT_OK);
    assert(h_snow.halo_intensity > h_clear.halo_intensity * 2.0f);
    assert(h_snow.halo_radius_m > h_clear.halo_radius_m);

    struct zstl_wet_streak s_wet, s_dry;
    assert(zstl_eval_wet_streak(&net.poles[0], cpos, &w_wet, &s_wet) == ZCONTRACT_OK);
    assert(zstl_eval_wet_streak(&net.poles[0], cpos, &w_dry, &s_dry) == ZCONTRACT_OK);
    assert(s_wet.streak_intensity > 0.05f && s_wet.streak_length_m > 2.0f);
    assert(s_dry.streak_intensity == 0.0f);

    struct zstl_gpu_light top[6];
    uint32_t out_n = 0;
    assert(zstl_query_nearest_gpu(&net, qpos, cpos, 50.0f, &w_wet, 6u, top, &out_n) == ZCONTRACT_OK);
    assert(out_n == 6u);
    /* Verify ascending distance ordering. */
    float prev_d2 = -1.0f;
    for (uint32_t i = 0; i < out_n; ++i) {
        float dx = top[i].pos_range[0] - qpos[0];
        float dy = top[i].pos_range[1] - qpos[1];
        float dz = top[i].pos_range[2] - qpos[2];
        float d2 = dx * dx + dy * dy + dz * dz;
        assert(d2 >= prev_d2 - 1e-4f);
        prev_d2 = d2;
    }

    /* Deactivating a pole decreases active_count and omits it from queries. */
    assert(zstl_network_set_active(&net, 1u, false) == ZCONTRACT_OK);
    assert(net.active_count == net.count - 1u);
}

static void test_golden_digest(void)
{
    struct zstl_downtown_spec spec;
    struct zstl_network net;
    assert(zstl_default_downtown_spec(&spec) == ZCONTRACT_OK);
    assert(zstl_network_generate_downtown(&net, &spec) == ZCONTRACT_OK);
    uint64_t digest = 0;
    assert(zstl_network_digest(&net, &digest) == ZCONTRACT_OK);
    printf("zstreetlight golden digest: %016" PRIx64 "\n", digest);
    assert(digest == 0x18454598a85f1415ULL);
}

static void test_adversarial_optics_and_bounds(void)
{
    assert(sizeof(struct zstl_gpu_light) == 64u);
    assert(alignof(struct zstl_gpu_light) == 16u);

    /* Negative pole Y and huge horizontal distance must yield finite non-negative streak. */
    struct zstl_network net;
    assert(zstl_network_init(&net) == ZCONTRACT_OK);
    const float neg_pos[3] = { 0.0f, -25.0f, 0.0f };
    assert(zstl_network_add_pole(&net, ZSTL_FIXTURE_COBRA_HEAD, ZSTL_LAMP_HPS_2200K,
                                 neg_pos, 0.0f, 0u, false, NULL) == ZCONTRACT_OK);
    const float cam_pos[3] = { 0.0f, 2.0f, 10.0f };
    const struct zstl_weather_opt wet = { 0.5f, 0.2f, 0.9f, 0.15f, 1.0f };
    struct zstl_wet_streak st;
    assert(zstl_eval_wet_streak(&net.poles[0], cam_pos, &wet, &st) == ZCONTRACT_OK);
    assert(isfinite(st.fresnel_boost) && st.fresnel_boost >= 0.0f && st.fresnel_boost <= 1.0f);
    assert(isfinite(st.streak_length_m) && st.streak_length_m > 0.0f);
    assert(isfinite(st.streak_intensity) && st.streak_intensity >= 0.0f);

    const float far_cam[3] = { 1.0e38f, -10.0f, -1.0e38f };
    assert(zstl_eval_wet_streak(&net.poles[0], far_cam, &wet, &st) == ZCONTRACT_OK);
    assert(isfinite(st.fresnel_boost) && isfinite(st.streak_length_m) && isfinite(st.streak_intensity));

    /* 32-bit unsigned multiplication overflow in grid_cols * grid_rows must be rejected. */
    struct zstl_downtown_spec spec;
    assert(zstl_default_downtown_spec(&spec) == ZCONTRACT_OK);
    spec.grid_cols = 65536u;
    spec.grid_rows = 65536u;
    assert(zstl_network_generate_downtown(&net, &spec) == ZCONTRACT_INVALID_ARG);

    /* Corrupted net->count and invalid pole optics must be rejected. */
    net.count = ZSTL_MAX_LIGHTS + 1u;
    assert(zstl_network_set_active(&net, 1u, false) == ZCONTRACT_INVALID_ARG);
    struct zstl_gpu_light out_l[2];
    uint32_t out_n = 99u;
    assert(zstl_query_nearest_gpu(&net, cam_pos, cam_pos, 100.0f, &wet, 2u, out_l, &out_n) == ZCONTRACT_INVALID_ARG);
    assert(out_n == 99u);

    net.count = 1u;
    net.poles[0].halo_mie_g = 1.0f;
    assert(zstl_query_nearest_gpu(&net, neg_pos, cam_pos, 100.0f, &wet, 2u, out_l, &out_n) == ZCONTRACT_INVALID_ARG);
    assert(out_n == 99u);
}

int main(void)
{
    test_presets_and_spectra();
    test_four_block_network_and_query();
    test_golden_digest();
    test_adversarial_optics_and_bounds();
    puts("test_zstreetlight: PASS");
    return 0;
}
