/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskinmesh/zskinmesh.h"
#include <stdio.h>

/* Twist one vertex, shared equally by two bones, through 180 degrees. */
int main(void)
{
    const zsk_vec3 pos[1] = { { 0, 1, 0 } }, nrm[1] = { { 0, 1, 0 } };
    const zsk_bone bones[2] = { { { 0, 0, 0, 1 }, {} },
                                { { 1, 0, 0, 0 }, {} } };
    const zsk_influence infl[1] = { { { 0, 1 }, { 32768, 32767 } } };
    const zsk_rig rig = { bones, 2, infl };
    const zsk_vertices in = { pos, nrm, 1 };
    zsk_vec3 p[2][1], n[2][1];

    if (zsk_skin_lbs(&rig, &in, &(zsk_output){ p[0], n[0] }) != ZSK_OK ||
        zsk_skin_dqs(&rig, &in, &(zsk_output){ p[1], n[1] }) != ZSK_OK) {
        fputs("zskinmesh: skinning refused\n", stderr);
        return 1;
    }
    printf("linear-blend    y=%.3f z=%.3f\n", (double)p[0][0].y,
           (double)p[0][0].z);
    printf("dual-quaternion y=%.3f z=%.3f\n", (double)p[1][0].y,
           (double)p[1][0].z);
    return 0;
}
