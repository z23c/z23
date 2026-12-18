// SPDX-License-Identifier: Apache-2.0
#include "zprobe/zprobe.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zprb_grid g;
    zprb_probe probe;
    zprb_vec n = {0,0,1}, origin = {0}, result;
    zprb_ray rays[6] = {
        {.direction={1,0,0}}, {.direction={-1,0,0}},
        {.direction={0,1,0}}, {.direction={0,-1,0}},
        {.direction={0,0,1}}, {.direction={0,0,-1}}
    };
    for (int i = 0; i < 6; ++i) {
        rays[i].radiance = (zprb_vec){1,1,1};
        rays[i].distance = 2;
    }
    if (!zprb_grid_init(&g,&probe,1,1,1,1,origin,1) ||
        !zprb_integrate(&probe,rays,6,1) ||
        !zprb_sample(&g,origin,n,n,0.01,0,&result))
        return 1;
    printf("E/pi = %.9f %.9f %.9f digest = %016" PRIx64 "\n",
           result.x,result.y,result.z,zprb_digest(&g));
    return 0;
}
