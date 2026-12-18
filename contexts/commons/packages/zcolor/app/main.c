/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zcolor/zcolor.h>
#include <stdio.h>

int main(void)
{
    struct zcol_rgb hdr = {4, 0.5f, 0.1f}, blue = {0, 0, 1}, white = {1, 1, 1};
    struct zcol_rgb linear, mapped, blend;
    float ratio;
    if (!zcol_tonemap_hdr(hdr, 1, ZCOL_TM_ACES_FILMIC, &linear) ||
        !zcol_linear_to_srgb(linear, &mapped) ||
        !zcol_mix_oklab(mapped, blue, 0.5f, &blend) ||
        !zcol_wcag_contrast(blend, white, &ratio)) {
        fputs("Color conversion failed\n", stderr);
        return 1;
    }
    printf("ACES sRGB (%.6f, %.6f, %.6f)\n", mapped.r, mapped.g, mapped.b);
    printf("OKLab midpoint with blue in sRGB (%.6f, %.6f, %.6f)\n", blend.r, blend.g, blend.b);
    printf("WCAG contrast against white %.6f:1\n", ratio);
    return 0;
}
