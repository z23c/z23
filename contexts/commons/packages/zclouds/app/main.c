/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zclouds/zclouds.h"
#include <stdio.h>

int main(void)
{
    zclouds_scene s = zclouds_default();
    zclouds_vec eye = {0,s.shell.ground,0};
    zclouds_ray rays[] = {{eye,{0,1,0}}, {eye,s.sun}, {eye,{1,0.1,0}}};
    zclouds_result pixels[3];
    if (!zclouds_render(&s,rays,3,pixels,3)) return 1;
    const char *names[] = {"zenith","sun","horizon"};
    for (unsigned i = 0; i < 3; ++i)
        printf("%s  radiance %.7f  transmission %.7f\n",
               names[i],pixels[i].radiance,pixels[i].transmission);
    return 0;
}
