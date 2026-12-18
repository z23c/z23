/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zheadlight/zheadlight.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zhdl_rig_cfg cfg;
    zhdl_default_rig_cfg(&cfg);

    struct zhdl_pose pose = {{4.5f, 0.0f, -18.0f}, 0.25f, 0.0f, 0.0f};
    struct zhdl_rig_state state;
    if (zhdl_eval_rig(&cfg, &pose, 1.75f, &state) != ZCONTRACT_OK) {
        fprintf(stderr, "zheadlight: rig eval failed\n");
        return 1;
    }

    struct zhdl_volumetric_sample vol;
    if (zhdl_march_volumetric_snow(&state,
                                   (struct zhdl_vec3){4.5f, 2.2f, -12.0f},
                                   (struct zhdl_vec3){-0.24f, -0.06f, -0.97f},
                                   1.0f, 40.0f, 48, &vol) != ZCONTRACT_OK) {
        fprintf(stderr, "zheadlight: volumetric march failed\n");
        return 1;
    }

    struct zhdl_wet_surface_eval wet;
    if (zhdl_eval_wet_asphalt(&cfg.asphalt,
                              (struct zhdl_vec3){0.0f, 1.0f, 0.0f},
                              (struct zhdl_vec3){0.0f, 0.18f, 0.98f},
                              (struct zhdl_vec3){0.0f, 0.20f, -0.98f},
                              &wet) != ZCONTRACT_OK) {
        fprintf(stderr, "zheadlight: wet asphalt eval failed\n");
        return 1;
    }

    struct zhdl_gpu_ubo ubo;
    if (zhdl_pack_ubo(&state, &ubo) != ZCONTRACT_OK) {
        fprintf(stderr, "zheadlight: ubo pack failed\n");
        return 1;
    }

    uint64_t digest = zhdl_ubo_digest(&ubo);
    if (digest != UINT64_C(0x82e24a6a9cb1bcb7)) {
        fprintf(stderr, "zheadlight: digest drift 0x%016" PRIx64 "\n", digest);
        return 1;
    }
    printf("zheadlight ubo_bytes=%zu vol_inscatter=(%.4f,%.4f,%.4f) trans=%.4f "
           "wet_fresnel=%.4f digest=0x%016" PRIx64 "\n",
           sizeof(ubo), vol.inscatter.r, vol.inscatter.g, vol.inscatter.b,
           vol.transmittance, wet.fresnel, digest);
    return 0;
}
