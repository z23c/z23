/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zltc/zltc.h"
#include <stdio.h>

int main(void)
{
    const zltc_vec panel[] = {{-1,-1,2},{-1,1,2},{1,1,2},{1,-1,2}};
    zltc_lobe diffuse = zltc_diffuse(), specular;
    if (!zltc_ggx(&specular,0.3,0.5,0.04,1)) return 1;
    printf("Panel diffuse %.8f specular %.8f\n",
           zltc_polygon(&diffuse,panel,4,ZLTC_FRONT),
           zltc_polygon(&specular,panel,4,ZLTC_FRONT));
    printf("Disk specular %.8f\n",
           zltc_disk(&specular,(zltc_vec){0,0,2},(zltc_vec){1,0,0},
                     (zltc_vec){0,-1,0},ZLTC_FRONT));
    return 0;
}
