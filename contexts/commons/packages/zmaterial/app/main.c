/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmaterial/zmaterial.h"

#include <stdio.h>
#include <string.h>

static bool render_selftest(void)
{
    zmat_surface s = {.base = {.base_color={1,1,1,1}, .metallic=1, .roughness=0.9f}};
    const double n[] = {0,0,1};
    double rgb[3];
    if (!zmat_bsdf_eval(&s,n,n,rgb) || !(rgb[0] > 0))
        return false;
    zmat_hair h = {0.4,0.3,0.02};
    zmat_organic leaf = {.scatter_radius_m=0.001, .transmission_weight=1};
    if (!zmat_hair_eval(&h,n,n,rgb) || !zmat_organic_eval(&leaf,n,-1,rgb))
        return false;
    return zmat_tonemap_aces(rgb[2]) > 0 && zmat_tonemap_agx(rgb[2]) < 1;
}


static bool material_selftest(void)
{
    zmat_pbr material;
    if (!zmat_pbr_preset(ZMAT_PRESET_GOLD, &material))
        return false;
    if (!zmat_pbr_validate(&material))
        return false;
    const float direction[3] = {0.0f, 0.0f, 1.0f};
    const float light_color[3] = {1.0f, 0.95f, 0.85f};
    float rgb[3];
    if (!zmat_eval_pbr_direct(&material, direction, direction, direction,
                              light_color, 2.0f, rgb))
        return false;
    return rgb[0] > 0.0f && rgb[1] > 0.0f && rgb[2] > 0.0f;
}

static bool texture_selftest(void)
{
    const uint8_t dark[4] = {20u, 30u, 40u, 255u};
    const uint8_t light[4] = {180u, 190u, 200u, 255u};
    uint8_t rgba[4u * 4u * 4u];
    uint8_t again[4u * 4u * 4u];
    uint8_t heights[4u * 4u];
    if (!zmat_tex_checker(4, 4, 2, 0, dark, light, rgba))
        return false;
    if (!zmat_tex_value_noise(4, 4, 2, 17u, rgba))
        return false;
    if (!zmat_tex_value_noise(4, 4, 2, 17u, again))
        return false;
    if (memcmp(rgba, again, sizeof rgba) != 0)
        return false;
    if (!zmat_tex_brick(4, 4, 2, 2, 1, 3u, light, dark, rgba))
        return false;
    if (!zmat_tex_wood_grain(4, 4, 3, 9u, rgba))
        return false;
    for (size_t i = 0; i < sizeof heights; ++i)
        heights[i] = (uint8_t)(i * 15u);
    return zmat_height_to_normal(heights, 4, 4, 1.5f, rgba);
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "selftest") != 0) {
        fputs("usage: zmaterial selftest\n", stderr);
        return 2;
    }
    bool passed = material_selftest() && render_selftest();
    if (!texture_selftest())
        passed = false;
    if (passed) {
        puts("zmaterial selftest ok");
        return 0;
    }
    fputs("zmaterial selftest failed\n", stderr);
    return 1;
}
