/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskinshade/zskinshade.h"
#include <stdio.h>

static bool diffusion(const zss_skin *skin)
{
    static zrc_vec3 texels[64 * 32];
    const zss_lut_desc desc = {64, 32, 400, 0};
    zss_tap taps[11];
    zrc_vec3 rim, sum = {0};
    if (zss_lut_bake(&skin->profile, &desc, texels, 64 * 32) != ZCONTRACT_OK ||
        zss_lut_eval(&desc, texels, 64 * 32, 0, 350, &rim) != ZCONTRACT_OK ||
        zss_kernel(&skin->profile, 0.012, 11, taps, 11) != ZCONTRACT_OK)
        return false;
    for (int i = 0; i < 11; ++i) {
        sum.x += taps[i].weight.x;
        sum.y += taps[i].weight.y;
        sum.z += taps[i].weight.z;
    }
    printf("terminator %.6f %.6f %.6f, kernel mass %.6f %.6f %.6f\n",
           rim.x, rim.y, rim.z, sum.x, sum.y, sum.z);
    return rim.x > rim.y && rim.y > rim.z;
}

static bool transmission(const zss_skin *skin)
{
    zss_geometry g = {.normal = {0, 0, 1}, .view = {0, 0, 1}, .light = {0, 0, -1}};
    const double thickness[] = {0.002, 0.008, 0.030};
    for (int i = 0; i < 3; ++i) {
        zss_direct out;
        g.thickness_m = thickness[i];
        if (zss_eval_direct(skin, &g, &out) != ZCONTRACT_OK)
            return false;
        printf("transmission %.3f m  %.6f %.6f %.6f\n",
               thickness[i], out.transmitted.x, out.transmitted.y, out.transmitted.z);
    }
    return true;
}

static bool furnace(const zss_skin *skin)
{
    zss_energy audit;
    if (zss_audit_energy(skin, 0.35, 0, 96, &audit) != ZCONTRACT_OK)
        return false;
    printf("furnace %.6f %.6f %.6f, bound %.6f\n",
           audit.total.x, audit.total.y, audit.total.z, audit.bound);
    return audit.total.x <= 1 && audit.total.y <= 1 && audit.total.z <= 1;
}

int main(void)
{
    zss_skin skin;
    if (zss_skin_preset(ZSS_FAIR, &skin) != ZCONTRACT_OK ||
        !diffusion(&skin) || !transmission(&skin) || !furnace(&skin))
        return 1;
    return 0;
}
