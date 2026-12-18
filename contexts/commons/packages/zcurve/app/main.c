/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcurve/zcurve.h"

#include <stdio.h>

int main(void)
{
    struct zcv_vec3 p[4] = {
        {0.f, 0.f, 0.f},
        {1.f, 0.f, 0.f},
        {2.f, 0.f, 0.f},
        {3.f, 0.f, 0.f}
    };
    struct zcv_vec3 pos, tangent;
    float cum[8];
    struct zcv_arc_lut lut = {.cum_len = cum};
    float eased = 0.f;

    if (!zcv_bezier3_eval(p, 0.5f, &pos, &tangent))
        return 1;
    if (!zcv_bezier3_build_lut(p, &lut, 8))
        return 1;
    if (!zcv_ease_eval(ZCV_EASE_SMOOTHSTEP, 0.5f, &eased))
        return 1;
    printf("mid %.6f %.6f %.6f\n", pos.x, pos.y, pos.z);
    printf("ease %.6f\n", eased);
    printf("arc %.6f\n", lut.total_len);
    return 0;
}
