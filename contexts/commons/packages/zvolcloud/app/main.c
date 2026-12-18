/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvolcloud/zvolcloud.h"
#include <stdio.h>

int main(void)
{
    const char *names[] = {"stratus", "cumulus", "cumulonimbus"};
    zvc_ray ray = {{0,0,0}, {0.8,0.6,0}, {0.6,0.8,0}, 1.7, 1.3, 1, 64, 12};
    for (int i = 0; i < 3; ++i) {
        zvc_result r;
        if (!zvc_march((zvc_field){i,42,1,6},ray,&r)) return 1;
        printf("%s T=%.6f scatter=%.6f rgb=(%.6f %.6f %.6f)\n",
               names[i], r.transmittance, r.scatter, r.rgb[0], r.rgb[1], r.rgb[2]);
    }
    return 0;
}
