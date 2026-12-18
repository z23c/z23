/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsportsaero/zsportsaero.h"
#include <stdio.h>

int main(void)
{
    zsa_ball ball;
    if (!zsa_preset(ZSA_GOLF, &ball)) return 1;
    zsa_air air = {.gravity=9.80665, .density=-1, .shear={0, 0.08, 0}};
    zsa_turf turf = {0.55, 0, 0.35};
    zsa_state s = {.velocity={65, 0, 13}, .omega={0, -260, 0}};
    double apex = 0;
    for (int i = 0; i < 30000; ++i) {
        zsa_state next;
        if (!zsa_step(&ball, &air, &s, 0.001, &next)) return 1;
        if (next.position.z > apex) apex = next.position.z;
        if (next.position.z <= 0) {
            next.position.z = 0;
            if (!zsa_bounce(&ball, &turf, &next, &s)) return 1;
            printf("Golf carry %.1f m, drift %.1f m, apex %.1f m\n"
                   "Forward speed %.1f m/s before bounce, %.1f m/s after\n",
                   next.position.x, next.position.y, apex, next.velocity.x, s.velocity.x);
            return 0;
        }
        s = next;
    }
    return 1;
}
