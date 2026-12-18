/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include "zheadlight/zheadlight.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>

static void test_asymmetric_headlight_beams(void)
{
    struct zhdl_rig_cfg cfg;
    zhdl_default_rig_cfg(&cfg);
    struct zhdl_pose pose = {{0.0f, 0.0f, 0.0f}, 0.0f, 0.0f, 0.0f};
    struct zhdl_rig_state low_st, high_st, off_st;

    assert(zhdl_eval_rig(&cfg, &pose, 0.0f, &low_st) == ZCONTRACT_OK);
    cfg.beam_mode = ZHDL_BEAM_HIGH;
    assert(zhdl_eval_rig(&cfg, &pose, 0.0f, &high_st) == ZCONTRACT_OK);
    cfg.beam_mode = ZHDL_BEAM_OFF;
    assert(zhdl_eval_rig(&cfg, &pose, 0.0f, &off_st) == ZCONTRACT_OK);

    /* Forward point ahead of vehicle: high beam stronger than low beam, off is 0. */
    struct zhdl_vec3 ahead = {0.0f, 0.5f, -25.0f};
    float a_low = zhdl_headlight_attenuation(&low_st.headlights[0], ZHDL_BEAM_LOW, ahead);
    float a_high = zhdl_headlight_attenuation(&high_st.headlights[0], ZHDL_BEAM_HIGH, ahead);
    float a_off = zhdl_headlight_attenuation(&off_st.headlights[0], ZHDL_BEAM_OFF, ahead);
    assert(a_low > 0.0f);
    assert(a_high >= a_low);
    assert(a_off == 0.0f);

    /* Behind vehicle or past range must be zero. */
    assert(zhdl_headlight_attenuation(&low_st.headlights[0], ZHDL_BEAM_LOW,
                                      (struct zhdl_vec3){0.0f, 1.0f, 10.0f}) == 0.0f);
    assert(zhdl_headlight_attenuation(&low_st.headlights[0], ZHDL_BEAM_LOW,
                                      (struct zhdl_vec3){0.0f, 1.0f, -150.0f}) == 0.0f);

    /* ECE/SAE asymmetric cutoff: curb side (+X) illuminates higher than oncoming (-X). */
    const struct zhdl_headlight_state *hl = &low_st.headlights[ZHDL_HEADLIGHT_RIGHT];
    struct zhdl_vec3 oncoming_eye = {hl->world_pos.x - 4.0f, hl->world_pos.y + 0.35f, hl->world_pos.z - 22.0f};
    struct zhdl_vec3 curb_sign = {hl->world_pos.x + 4.0f, hl->world_pos.y + 0.35f, hl->world_pos.z - 22.0f};
    float att_oncoming = zhdl_headlight_attenuation(hl, ZHDL_BEAM_LOW, oncoming_eye);
    float att_curb = zhdl_headlight_attenuation(hl, ZHDL_BEAM_LOW, curb_sign);
    assert(att_curb > att_oncoming * 2.0f);
}

static void test_shadow_frustum_projection(void)
{
    struct zhdl_rig_cfg cfg;
    zhdl_default_rig_cfg(&cfg);
    struct zhdl_pose pose = {{12.0f, 0.0f, -5.0f}, 0.35f, 0.0f, 0.0f};
    struct zhdl_rig_state st_gl, st_vk;

    cfg.depth_range = ZHDL_DEPTH_OPENGL_NEG1_1;
    assert(zhdl_eval_rig(&cfg, &pose, 1.25f, &st_gl) == ZCONTRACT_OK);
    cfg.depth_range = ZHDL_DEPTH_VULKAN_0_1;
    assert(zhdl_eval_rig(&cfg, &pose, 1.25f, &st_vk) == ZCONTRACT_OK);

    /* Point 15 m straight ahead of Headlight_L must lie inside all 6 frustum planes. */
    const struct zhdl_headlight_state *hl = &st_gl.headlights[ZHDL_HEADLIGHT_LEFT];
    struct zhdl_vec3 target = {
        hl->world_pos.x + hl->world_dir.x * 15.0f,
        hl->world_pos.y + hl->world_dir.y * 15.0f,
        hl->world_pos.z + hl->world_dir.z * 15.0f
    };
    for (int p = 0; p < ZHDL_FRUSTUM_PLANES; ++p) {
        const float *pl = hl->shadow.planes[p];
        float d = pl[0] * target.x + pl[1] * target.y + pl[2] * target.z + pl[3];
        assert(d > 0.0f);
    }

    /* Vulkan depth mapping differs from OpenGL projection entry [10] and [14]. */
    assert(fabsf(st_gl.headlights[0].shadow.proj[10] - st_vk.headlights[0].shadow.proj[10]) > 1e-4f);
    assert(zhdl_build_shadow_frustum(NULL, 0.1f, 50.0f, 1.0f, 1.0f,
                                     ZHDL_DEPTH_OPENGL_NEG1_1, NULL) == ZCONTRACT_INVALID_ARG);
}

static void test_beacons_and_volumetric_snow(void)
{
    struct zhdl_rig_cfg cfg;
    zhdl_default_rig_cfg(&cfg);
    struct zhdl_pose pose = {{0.0f, 0.0f, 0.0f}, 0.0f, 0.0f, 0.0f};
    struct zhdl_rig_state st0, st1;

    assert(zhdl_eval_rig(&cfg, &pose, 0.0f, &st0) == ZCONTRACT_OK);
    assert(zhdl_eval_rig(&cfg, &pose, 0.125f, &st1) == ZCONTRACT_OK);

    /* Left and right rotators are opposite in phase (pi offset). */
    float dot_lr = st0.beacons[0].world_dir.x * st0.beacons[1].world_dir.x +
                   st0.beacons[0].world_dir.z * st0.beacons[1].world_dir.z;
    assert(dot_lr < -0.99f);
    assert(fabsf(st0.beacons[0].phase_rad - st1.beacons[0].phase_rad) > 0.5f);

    /* Strobe mode toggles sharply between peak flash and trough. */
    cfg.beacons[0].mode = ZHDL_BEACON_STROBE;
    cfg.beacons[1].mode = ZHDL_BEACON_ALTERNATING;
    struct zhdl_rig_state st_peak, st_dark;
    assert(zhdl_eval_rig(&cfg, &pose, 0.01f, &st_peak) == ZCONTRACT_OK);
    assert(zhdl_eval_rig(&cfg, &pose, 0.25f, &st_dark) == ZCONTRACT_OK);
    assert(st_peak.beacons[0].flash_envelope > 0.9f);
    assert(st_dark.beacons[0].flash_envelope < 0.1f);

    /* Henyey-Greenstein forward scattering exceeds backscatter for g > 0. */
    assert(zhdl_hg_phase(1.0f, 0.72f) > zhdl_hg_phase(-1.0f, 0.72f) * 10.0f);

    /* Volumetric march through headlight cones produces warm scattering & <1 transmittance. */
    struct zhdl_volumetric_sample vol;
    assert(zhdl_march_volumetric_snow(&st0,
                                      (struct zhdl_vec3){0.0f, 1.5f, 2.0f},
                                      (struct zhdl_vec3){0.0f, -0.05f, -1.0f},
                                      1.0f, 35.0f, 48, &vol) == ZCONTRACT_OK);
    assert(vol.inscatter.r > 0.0f && vol.inscatter.g > 0.0f && vol.inscatter.b > 0.0f);
    assert(vol.transmittance > 0.05f && vol.transmittance < 0.95f);

    /* Forward scatter (looking toward oncoming headlights) must strongly exceed backscatter
     * (looking along the beam from behind the lamps) across the same illuminated segment. */
    struct zhdl_volumetric_sample vol_behind, vol_oncoming;
    assert(zhdl_march_volumetric_snow(&st0,
                                      (struct zhdl_vec3){0.0f, 0.7f, -9.0f},
                                      (struct zhdl_vec3){0.0f, 0.0f, -1.0f},
                                      1.0f, 16.0f, 48, &vol_behind) == ZCONTRACT_OK);
    assert(zhdl_march_volumetric_snow(&st0,
                                      (struct zhdl_vec3){0.0f, 0.7f, -26.0f},
                                      (struct zhdl_vec3){0.0f, 0.0f, 1.0f},
                                      1.0f, 16.0f, 48, &vol_oncoming) == ZCONTRACT_OK);
    assert(vol_behind.inscatter.r > 0.0f);
    assert(vol_oncoming.inscatter.r > vol_behind.inscatter.r * 10.0f);
    assert(vol_oncoming.inscatter.g > vol_behind.inscatter.g * 10.0f);
    assert(vol_oncoming.inscatter.b > vol_behind.inscatter.b * 10.0f);
}

static void test_nan_and_bounds_hardening(void)
{
    struct zhdl_rig_cfg cfg;
    zhdl_default_rig_cfg(&cfg);
    struct zhdl_pose pose = {{0.0f, 0.0f, 0.0f}, 0.0f, 0.0f, 0.0f};
    struct zhdl_rig_state st;
    assert(zhdl_eval_rig(&cfg, &pose, 0.0f, &st) == ZCONTRACT_OK);

    struct zhdl_shadow_frustum fr;
    assert(zhdl_build_shadow_frustum(&st.headlights[0], NAN, 50.0f, 1.0f, 1.6f,
                                     ZHDL_DEPTH_OPENGL_NEG1_1, &fr) == ZCONTRACT_INVALID_ARG);
    assert(zhdl_build_shadow_frustum(&st.headlights[0], 0.5f, INFINITY, 1.0f, 1.6f,
                                     ZHDL_DEPTH_OPENGL_NEG1_1, &fr) == ZCONTRACT_INVALID_ARG);

    struct zhdl_volumetric_sample vol;
    assert(zhdl_march_volumetric_snow(&st,
                                      (struct zhdl_vec3){NAN, 1.0f, 0.0f},
                                      (struct zhdl_vec3){0.0f, 0.0f, -1.0f},
                                      1.0f, 20.0f, 16, &vol) == ZCONTRACT_INVALID_ARG);
    assert(zhdl_march_volumetric_snow(&st,
                                      (struct zhdl_vec3){0.0f, 1.0f, 0.0f},
                                      (struct zhdl_vec3){0.0f, 0.0f, -1.0f},
                                      1.0f, INFINITY, 16, &vol) == ZCONTRACT_INVALID_ARG);

    struct zhdl_wet_asphalt_cfg bad_wet = cfg.asphalt;
    bad_wet.water_ior = NAN;
    struct zhdl_wet_surface_params wp;
    assert(zhdl_wet_asphalt_params(&bad_wet, &wp) == ZCONTRACT_INVALID_ARG);

    /* Snowfall rate must clamp identically in headlight_asym_params[3] and fog_vol_params[0]. */
    st.snow.snowfall_rate = 50.0f;
    struct zhdl_gpu_ubo ubo;
    assert(zhdl_pack_ubo(&st, &ubo) == ZCONTRACT_OK);
    assert(fabsf(ubo.headlight_asym_params[0][3] - ubo.fog_vol_params[0]) < 1e-6f);
}

static void test_wet_asphalt_and_ubo_golden(void)
{
    struct zhdl_rig_cfg cfg;
    zhdl_default_rig_cfg(&cfg);

    /* Grazing angle Fresnel must strongly exceed near-normal incidence. */
    struct zhdl_wet_surface_eval normal_ev, graze_ev;
    struct zhdl_vec3 up = {0.0f, 1.0f, 0.0f};
    assert(zhdl_eval_wet_asphalt(&cfg.asphalt, up,
                                 (struct zhdl_vec3){0.0f, 0.99f, 0.14f},
                                 (struct zhdl_vec3){0.0f, 0.99f, -0.14f},
                                 &normal_ev) == ZCONTRACT_OK);
    assert(zhdl_eval_wet_asphalt(&cfg.asphalt, up,
                                 (struct zhdl_vec3){0.0f, 0.12f, 0.99f},
                                 (struct zhdl_vec3){0.0f, 0.12f, -0.99f},
                                 &graze_ev) == ZCONTRACT_OK);
    assert(graze_ev.fresnel > normal_ev.fresnel * 5.0f);
    assert(graze_ev.specular_lobe > 0.0f);

    /* std140 UBO packing, offsets, flat float array parity, and golden digest. */
    assert(sizeof(struct zhdl_gpu_ubo) == ZHDL_UBO_FLOAT_COUNT * sizeof(float));
    assert(offsetof(struct zhdl_gpu_ubo, headlight_pos_range) == 128);
    assert(offsetof(struct zhdl_gpu_ubo, beacon_pos_range) == 256);
    assert(offsetof(struct zhdl_gpu_ubo, fog_vol_params) == 368);

    struct zhdl_pose pose = {{4.5f, 0.0f, -18.0f}, 0.25f, 0.0f, 0.0f};
    struct zhdl_rig_state state;
    assert(zhdl_eval_rig(&cfg, &pose, 1.75f, &state) == ZCONTRACT_OK);

    struct zhdl_gpu_ubo ubo;
    float flat[ZHDL_UBO_FLOAT_COUNT];
    size_t written = 0;
    assert(zhdl_pack_ubo(&state, &ubo) == ZCONTRACT_OK);
    assert(zhdl_pack_ubo_floats(&state, flat, ZHDL_UBO_FLOAT_COUNT, &written) == ZCONTRACT_OK);
    assert(written == ZHDL_UBO_FLOAT_COUNT);
    assert(zhdl_pack_ubo_floats(&state, flat, 16, &written) == ZCONTRACT_CAPACITY);

    uint64_t digest = zhdl_ubo_digest(&ubo);
    assert(digest == UINT64_C(0x82e24a6a9cb1bcb7));
    assert(digest == zhdl_ubo_digest(&ubo));
    printf("zheadlight golden ubo digest: 0x%016" PRIx64 "\n", digest);
}

int main(void)
{
    test_asymmetric_headlight_beams();
    test_shadow_frustum_projection();
    test_beacons_and_volumetric_snow();
    test_nan_and_bounds_hardening();
    test_wet_asphalt_and_ubo_golden();
    puts("test_zheadlight: PASS");
    return 0;
}
