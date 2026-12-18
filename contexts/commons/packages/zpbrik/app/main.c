/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpbrik/zpbrik.h"
#include <stdio.h>
int main(void)
{
    zp_rig r = {.count = 3};
    for (int i = 0; i < 3; i++)
        r.bone[i] =
            (zp_bone){.parent = i - 1, .mass = 1, .offset = {i ? 1 : 0, 0, 0}, .local = {1, 0, 0, 0}};
    zp_pose keys[4], contact;
    for (int i = 0; i < 4; i++)
        if (!zp_foot(&keys[i], (zp_vec){1 + 0.1 * i, 0, 0}, 0.2 * i, 0.2 * i, 0.15, 0.05 * i))
            return 1;
    for (int frame = 0; frame <= 8; frame++) {
        if (!zp_warp(&contact, keys, frame / 8.0))
            return 1;
        zp_goal foot = {.tip = 2, .target = contact.position};
        if (!zp_solve(&r, &foot, 1, NULL, 64))
            return 1;
        zp_vec p = r.world[2].position;
        printf("%d  foot (%f, %f, %f)\n", frame, p.x, p.y, p.z);
    }
    return 0;
}
