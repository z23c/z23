/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zcolorgrade/zcolorgrade.h>

#include <inttypes.h>
#include <stdio.h>

static const uint64_t ZCG_GOLDEN = UINT64_C(0xc9d6ee4ef5e0f821);

static const float k_src[] = {
    0.00f, 0.00f, 0.00f,
    0.18f, 0.18f, 0.18f,
    1.00f, 0.90f, 0.70f,
    0.80f, 0.15f, 0.10f,
    0.10f, 0.35f, 0.85f,
    0.45f, 0.55f, 0.40f,
    -0.0f, 0.25f, 0.50f,
    1.20f, -0.10f, 0.30f
};

int main(void)
{
    struct zcg_params params;
    static float rgb[17 * 17 * 17 * 3];
    float dst[sizeof k_src / sizeof k_src[0]];
    struct zcg_lut3d lut = {17, rgb};
    uint64_t digest = 0;
    zcg_params_neutral(&params);
    params.exposure_ev = 0.35f;
    params.temperature_k = 4800.0f;
    params.tint = 0.12f;
    params.contrast = 1.2f;
    params.saturation = 1.15f;
    params.lift[2] = 0.02f;
    params.gamma[0] = 0.92f;
    params.gain[0] = 1.08f;
    params.shadow_tint[2] = 0.55f;
    params.highlight_tint[0] = 0.95f;
    params.highlight_tint[1] = 0.80f;
    params.split_balance = -0.2f;
    params.split_strength = 0.4f;
    if (zcg_lut_bake(&params, &lut) != ZCG_OK)
        return 1;
    if (zcg_apply_image(&lut, k_src, dst, 8, 0.85f) != ZCG_OK)
        return 1;
    if (zcg_image_digest(dst, 8, &digest) != ZCG_OK)
        return 1;
    if (digest != ZCG_GOLDEN)
        return 1;
    printf("zcolorgrade FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
