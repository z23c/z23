/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspectralbrdf/zspectralbrdf.h"
#include <stdio.h>

int main(void)
{
    zsb_curve curve;
    if (!zsb_fit((zsb_vec){0.8,0.3,0.1}, &curve)) return 1;
    double power[ZSB_COUNT];
    for (int i = 0; i < ZSB_COUNT; ++i)
        power[i] = zsb_d65(380+i)*zsb_eval(curve,380+i);
    zsb_vec xyz;
    if (!zsb_xyz(power, ZSB_COUNT, &xyz)) return 1;
    zsb_vec rgb = zsb_srgb(xyz);
    printf("D65 linear RGB %.6f %.6f %.6f\n", rgb.x, rgb.y, rgb.z);
    printf("1800 K at 650 nm %.6f W/(m2 sr nm)\n", zsb_planck(650,1800));
    zsb_packet packet;
    if (!zsb_hero(0.12, (double[4]){1,1,1,1}, &packet)) return 1;
    for (int i = 0; i < 4; ++i)
        printf("%.1f nm reflectance %.6f\n", packet.nm[i], zsb_eval(curve,packet.nm[i]));
    return 0;
}
