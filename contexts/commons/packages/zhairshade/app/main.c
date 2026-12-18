/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhairshade/zhairshade.h"
#include <math.h>
#include <stdio.h>

#define RAD 0.01745329251994329577

static const zrc_vec3 tangent = {0, 1, 0};
static const zrc_vec3 light = {1, 0, 0};

static bool show_highlights(const zhs_material *m)
{
    int r_peak = 0, trt_peak = 0;
    double r_max = 0.0, trt_max = 0.0;
    for (int degrees = -70; degrees <= 70; ++degrees) {
        double theta = degrees * RAD;
        zrc_vec3 view = {cos(theta), sin(theta), 0};
        zhs_scattering s;
        if (zhs_eval(m, &tangent, &light, &view, &s) != ZCONTRACT_OK)
            return false;
        if (s.r.x > r_max) {
            r_max = s.r.x;
            r_peak = degrees;
        }
        if (s.trt.x > trt_max) {
            trt_max = s.trt.x;
            trt_peak = degrees;
        }
    }
    printf("Chestnut highlights (degrees): R %+d, TRT %+d\n", r_peak, trt_peak);
    return r_peak >= -7 && r_peak <= -5 && trt_peak >= 11 && trt_peak <= 13;
}

static bool show_halo(const zhs_material *m)
{
    zrc_vec3 back = {-1, 0, 0};
    zhs_scattering f, b;
    if (zhs_eval(m, &tangent, &light, &light, &f) != ZCONTRACT_OK ||
        zhs_eval(m, &tangent, &light, &back, &b) != ZCONTRACT_OK)
        return false;
    printf("Chestnut TT (red channel): front %.6f, back %.6f\n", f.tt.x, b.tt.x);
    return b.tt.x > 100.0 * f.tt.x;
}

static bool show_furnace(zhs_preset preset, const char *label)
{
    zhs_material m;
    zrc_vec3 energy;
    if (zhs_material_preset(preset, &m) != ZCONTRACT_OK ||
        zhs_furnace(&m, &tangent, &light, &energy) != ZCONTRACT_OK)
        return false;
    printf("%s furnace RGB: %.6f %.6f %.6f\n", label, energy.x, energy.y, energy.z);
    return energy.x <= 1.0 && energy.y <= 1.0 && energy.z <= 1.0;
}

int main(void)
{
    zhs_material chestnut;
    if (zhs_material_preset(ZHS_CHESTNUT, &chestnut) != ZCONTRACT_OK ||
        !show_highlights(&chestnut) || !show_halo(&chestnut) ||
        !show_furnace(ZHS_JET_BLACK, "Jet black") ||
        !show_furnace(ZHS_SILVER_GRAY, "Silver gray")) {
        fputs("Hair scattering scenario failed\n", stderr);
        return 1;
    }
    return 0;
}
