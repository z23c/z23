/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zsnowspray/zsnowspray.h"
#include <inttypes.h>
#include <stdio.h>

static struct zspr_particle app_pool[1024];
static struct zspr_gpu_instance app_inst[1024];

int main(void)
{
    struct zhdl_rig_cfg rig_cfg;
    zhdl_default_rig_cfg(&rig_cfg);

    struct zspr_env_cfg env;
    struct zspr_vehicle_input veh;
    zspr_default_env(&env);
    zspr_default_vehicle(&veh);

    struct zspr_system sys;
    if (zspr_init(&sys, app_pool, 1024, 300, UINT64_C(0x55aa77cc), &env) != ZCONTRACT_OK) {
        fprintf(stderr, "zsnowspray: init failed\n");
        return 1;
    }

    for (int f = 0; f < 30; ++f) {
        veh.pose.position.z -= veh.speed_m_s * (1.0f / 30.0f);
        env.camera_pos.z = veh.pose.position.z + 8.0f;
        if (zspr_step(&sys, &veh, &env, 1.0f / 30.0f) != ZCONTRACT_OK) {
            fprintf(stderr, "zsnowspray: step failed\n");
            return 1;
        }
    }

    struct zhdl_rig_state rig;
    if (zhdl_eval_rig(&rig_cfg, &veh.pose, 1.0f, &rig) != ZCONTRACT_OK) {
        fprintf(stderr, "zsnowspray: rig eval failed\n");
        return 1;
    }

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

    uint32_t packed = 0;
    if (zspr_pack_instances(&sys, &lenv, app_inst, 1024, &packed) != ZCONTRACT_OK) {
        fprintf(stderr, "zsnowspray: pack failed\n");
        return 1;
    }

    struct zspr_stats st;
    (void)zspr_query_stats(&sys, &st);
    uint64_t digest = zspr_instances_digest(app_inst, packed);
    if (digest != UINT64_C(0x87079715e5eb3197)) {
        fprintf(stderr, "zsnowspray: digest drift 0x%016" PRIx64 "\n", digest);
        return 1;
    }
    printf("zsnowspray active=%u (blade=%u wake=%u wheel=%u ambient=%u) packed=%u "
           "bytes=%zu digest=0x%016" PRIx64 "\n",
           st.total_active, st.blade_plume_count, st.wake_count,
           st.wheel_spray_count, st.ambient_snow_count, packed,
           (size_t)packed * sizeof(struct zspr_gpu_instance), digest);
    return 0;
}
