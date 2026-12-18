/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include "zsnowspray/zsnowspray.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>

static struct zspr_particle g_pool[1024];
static struct zspr_gpu_instance g_inst[1024];
static float g_tight[1024 * ZSPR_TIGHT_INSTANCE_FLOATS];

static void test_emitters_and_blade_coupling(void)
{
    struct zspr_env_cfg env;
    struct zspr_vehicle_input veh;
    struct zspr_system sys;
    zspr_default_env(&env);
    zspr_default_vehicle(&veh);

    assert(zspr_init(&sys, g_pool, 1024, 256, UINT64_C(0x20260123), &env) == ZCONTRACT_OK);
    for (int f = 0; f < 25; ++f) {
        veh.pose.position.z -= veh.speed_m_s * 0.04f;
        env.camera_pos.z = veh.pose.position.z + 8.0f;
        assert(zspr_step(&sys, &veh, &env, 0.04f) == ZCONTRACT_OK);
    }

    struct zspr_stats st;
    assert(zspr_query_stats(&sys, &st) == ZCONTRACT_OK);
    assert(st.ambient_snow_count == 256);
    assert(st.blade_plume_count > 10);
    assert(st.wake_count > 10);
    assert(st.wheel_spray_count > 10);

    /* Blade angle +0.42 rad casts plume predominantly to +X (right curb). */
    double avg_vx = 0.0;
    uint32_t plume_n = 0;
    for (uint32_t i = 0; i < 1024; ++i) {
        if (g_pool[i].kind == ZSPR_KIND_BLADE_PLUME) {
            avg_vx += g_pool[i].vel.x;
            plume_n++;
        }
    }
    assert(plume_n > 0);
    assert((avg_vx / (double)plume_n) > 1.5);
}

static void test_camera_wrapped_ambient_volume(void)
{
    struct zspr_env_cfg env;
    struct zspr_vehicle_input veh;
    struct zspr_system sys;
    zspr_default_env(&env);
    zspr_default_vehicle(&veh);
    veh.speed_m_s = 0.0f;
    veh.blade_lowered = 0.0f;

    assert(zspr_init(&sys, g_pool, 256, 200, UINT64_C(42), &env) == ZCONTRACT_OK);
    /* Teleport camera far away and step; all 200 ambient snowflakes must wrap inside volume. */
    env.camera_pos = (struct zhdl_vec3){120.0f, 5.0f, -340.0f};
    assert(zspr_step(&sys, &veh, &env, 0.05f) == ZCONTRACT_OK);

    for (uint32_t i = 0; i < 200; ++i) {
        assert(g_pool[i].kind == ZSPR_KIND_AMBIENT_SNOW);
        assert(fabsf(g_pool[i].pos.x - env.camera_pos.x) <= env.ambient_half_extent.x + 1e-3f);
        assert(fabsf(g_pool[i].pos.y - env.camera_pos.y) <= env.ambient_half_extent.y + 1e-3f);
        assert(fabsf(g_pool[i].pos.z - env.camera_pos.z) <= env.ambient_half_extent.z + 1e-3f);
    }
}

static void test_lighting_and_gpu_packing_golden(void)
{
    struct zhdl_rig_cfg rig_cfg;
    zhdl_default_rig_cfg(&rig_cfg);
    struct zspr_env_cfg env;
    struct zspr_vehicle_input veh;
    struct zspr_system sys;
    zspr_default_env(&env);
    zspr_default_vehicle(&veh);

    assert(zspr_init(&sys, g_pool, 1024, 300, UINT64_C(0x55aa77cc), &env) == ZCONTRACT_OK);
    for (int f = 0; f < 30; ++f) {
        veh.pose.position.z -= veh.speed_m_s * (1.0f / 30.0f);
        env.camera_pos.z = veh.pose.position.z + 8.0f;
        assert(zspr_step(&sys, &veh, &env, 1.0f / 30.0f) == ZCONTRACT_OK);
    }

    struct zhdl_rig_state rig;
    assert(zhdl_eval_rig(&rig_cfg, &veh.pose, 1.0f, &rig) == ZCONTRACT_OK);

    struct zspr_streetlight lamps[2] = {
        {{6.0f, 7.5f, veh.pose.position.z - 8.0f}, {1.0f, 0.78f, 0.45f}, 45.0f, 28.0f},
        {{-6.0f, 7.5f, veh.pose.position.z - 18.0f}, {1.0f, 0.80f, 0.50f}, 45.0f, 28.0f}
    };
    struct zspr_light_env lenv = {
        .vehicle_rig = &rig,
        .streetlights = lamps,
        .streetlight_count = 2,
        .ambient_sky = env.ambient_sky_rgb,
        .camera_pos = env.camera_pos,
        .max_draw_dist_m = 60.0f
    };

    /* Point inside headlight cone is brightly illuminated vs dark point far behind. */
    struct zhdl_rgb in_cone = zspr_illuminate_point(
        &lenv, (struct zhdl_vec3){0.0f, 0.8f, veh.pose.position.z - 12.0f},
        ZSPR_KIND_BLADE_PLUME);
    struct zhdl_rgb far_back = zspr_illuminate_point(
        &lenv, (struct zhdl_vec3){0.0f, 0.8f, veh.pose.position.z + 50.0f},
        ZSPR_KIND_AMBIENT_SNOW);
    assert(in_cone.r > far_back.r * 3.0f);

    uint32_t packed = 0;
    uint32_t tight_n = 0;
    assert(zspr_pack_instances(&sys, &lenv, g_inst, 1024, &packed) == ZCONTRACT_OK);
    assert(zspr_pack_tight_floats(&sys, &lenv, g_tight, 1024 * ZSPR_TIGHT_INSTANCE_FLOATS, &tight_n) == ZCONTRACT_OK);
    assert(packed > 300);
    assert(packed == tight_n);
    assert(fabsf(g_tight[0] - g_inst[0].pos[0]) < 1e-6f);
    assert(fabsf(g_tight[7] - g_inst[0].lit_rgba[0]) < 1e-6f);
    assert(sizeof(struct zspr_gpu_instance) == 48);

    uint64_t digest = zspr_instances_digest(g_inst, packed);
    assert(digest == UINT64_C(0x87079715e5eb3197));
    assert(digest == zspr_instances_digest(g_inst, packed));
    printf("zsnowspray golden digest: 0x%016" PRIx64 " (packed=%u)\n", digest, packed);
}

static void test_stop_clears_backlog_and_validation(void)
{
    struct zspr_env_cfg env;
    struct zspr_vehicle_input veh;
    struct zspr_system sys;
    zspr_default_env(&env);
    zspr_default_vehicle(&veh);

    /* Reject NaN / zero ambient_half_extent in both zspr_init and zspr_step. */
    struct zspr_env_cfg bad_env = env;
    bad_env.ambient_half_extent.x = NAN;
    assert(zspr_init(&sys, g_pool, 256, 64, UINT64_C(7), &bad_env) == ZCONTRACT_INVALID_ARG);
    bad_env.ambient_half_extent.x = 0.0f;
    assert(zspr_init(&sys, g_pool, 256, 64, UINT64_C(7), &bad_env) == ZCONTRACT_INVALID_ARG);

    assert(zspr_init(&sys, g_pool, 1024, 64, UINT64_C(0x9988), &env) == ZCONTRACT_OK);
    assert(zspr_step(&sys, &veh, &bad_env, 0.05f) == ZCONTRACT_INVALID_ARG);

    struct zspr_vehicle_input bad_veh = veh;
    bad_veh.speed_m_s = NAN;
    assert(zspr_step(&sys, &bad_veh, &env, 0.05f) == ZCONTRACT_INVALID_ARG);

    /* Drive fast in deep snow with large dt so raw rate >> per-step cap (64/32/48). */
    veh.speed_m_s = 35.0f;
    veh.velocity = (struct zhdl_vec3){0.0f, 0.0f, -35.0f};
    veh.snow_depth_m = 1.5f;
    veh.blade_lowered = 1.0f;
    for (int f = 0; f < 10; ++f) {
        assert(zspr_step(&sys, &veh, &env, 0.2f) == ZCONTRACT_OK);
    }
    assert(sys.emit_accum_blade < 1.0f);
    assert(sys.emit_accum_wake < 1.0f);
    assert(sys.emit_accum_wheel < 1.0f);

    /* Come to a full stop and let existing particles expire (max life ~3.0s):
     * zero ghost blade/wake/wheel particles may be emitted from accumulator debt. */
    veh.speed_m_s = 0.0f;
    veh.velocity = (struct zhdl_vec3){0.0f, 0.0f, 0.0f};
    veh.blade_lowered = 0.0f;
    for (int f = 0; f < 20; ++f) {
        assert(zspr_step(&sys, &veh, &env, 0.2f) == ZCONTRACT_OK);
    }
    struct zspr_stats st;
    assert(zspr_query_stats(&sys, &st) == ZCONTRACT_OK);
    assert(st.blade_plume_count == 0);
    assert(st.wake_count == 0);
    assert(st.wheel_spray_count == 0);
    assert(st.ambient_snow_count == 64);

    /* Low-speed wheel spray must rotate across both left and right wheels. */
    veh.speed_m_s = 1.5f;
    veh.velocity = (struct zhdl_vec3){0.0f, 0.0f, -1.5f};
    veh.snow_depth_m = 0.2f;
    veh.blade_lowered = 0.0f;
    bool saw_left = false;
    bool saw_right = false;
    for (int f = 0; f < 12; ++f) {
        assert(zspr_step(&sys, &veh, &env, 0.05f) == ZCONTRACT_OK);
        for (uint32_t i = 64; i < 1024; ++i) {
            if (g_pool[i].kind == ZSPR_KIND_WHEEL_SPRAY) {
                if (g_pool[i].pos.x < 0.0f) saw_left = true;
                if (g_pool[i].pos.x > 0.0f) saw_right = true;
            }
        }
    }
    assert(saw_left && saw_right);
}

int main(void)
{
    test_emitters_and_blade_coupling();
    test_camera_wrapped_ambient_volume();
    test_stop_clears_backlog_and_validation();
    test_lighting_and_gpu_packing_golden();
    puts("test_zsnowspray: PASS");
    return 0;
}
