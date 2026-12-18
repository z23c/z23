/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdenoise/zdenoise.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    float depth[] = {1, 1, 1, 1}, normal[] = {0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1}, motion[8] = {0};
    struct zdn_gbuffer g = {2, 2, depth, normal, motion};
    struct zdn_temporal_cfg temporal = {0.1f, 1, 0.05f, 0.9f, 2, 8};
    struct zdn_atrous_cfg spatial = {1, 2, 0.1f, 0.05f};
    float current[] = {0.2f, 0.3f, 0.4f, 0.4f, 0.5f, 0.6f, 0.5f, 0.6f, 0.7f, 0.7f, 0.8f, 0.9f};
    float previous[12], rgb[12], var[4], filtered[12], scratch[48], output[48];
    uint16_t age[] = {1, 1, 1, 1}, history[4];
    for (int i = 0; i < 12; ++i)
        previous[i] = current[i] + 0.04f;
    if (!zdn_temporal_reproject(current, previous, &g, &g, age, &temporal, rgb, history, var) ||
        !zdn_atrous_filter(rgb, var, &g, &spatial, filtered) ||
        !zdn_upscale_bilinear_rcas(filtered, 2, 2, 4, 4, 0.75f, scratch, 48, output)) {
        fputs("Reconstruction failed\n", stderr);
        return 1;
    }
    uint64_t digest = UINT64_C(14695981039346656037);
    const unsigned char *bytes = (const unsigned char *)&output;
    for (size_t i = 0; i < sizeof output; ++i)
        digest = (digest ^ bytes[i]) * UINT64_C(1099511628211);
    printf("zdenoise 2x2 -> 4x4, history %u, FNV-1a-64 %016" PRIx64 "\n", (unsigned)history[0],
           digest);
    struct zdn_svgf_state state[4];
    struct zdn_taa_pixel target[16];
    struct zdn_svgf_cfg cfg = {4, 32, 1};
    uint32_t mesh[4] = {0};
    if (!zdn_svgf_denoise(current, &g, mesh, &cfg, NULL, state, scratch, 48, filtered) ||
        !zdn_taa_upscale(filtered, &g, zdn_halton_jitter(0), 4, 4, NULL, target))
        return 1;
    printf("SVGF vs input %.3f dB, SSIM %.5f, upscaled red %.4f\n",
           zdn_metric_psnr(current, filtered, 2, 2), zdn_metric_ssim(current, filtered, 2, 2),
           (double)target[0].rgb[0]);
    return 0;
}
