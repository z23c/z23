// SPDX-License-Identifier: Apache-2.0
#include <zrotorcraft/zrotorcraft.h>
#include <math.h>
#include <stdio.h>

int main(void)
{
    zrot_model model = zrot_reference();
    zrot_trim trim;
    double height = 4*model.radius;
    if (!zrot_hover_trim(&model,height,&trim)) return 1;
    zrot_state state = {.pos = {0,0,height},
        .quat = {cos(trim.roll_trim/2),sin(trim.roll_trim/2),0,0}};
    for (int i = 0; i < 360; ++i) {
        if (i == 300) trim.control.cyclic_pitch = 0.06;
        zrot_state next;
        if (!zrot_step(&model,&state,&trim.control,1.0/60,&next)) return 1;
        state = next;
        if (i == 299 || i == 359)
            printf("t=%d s  height=%.9f m  forward=%.6f m/s  yaw rate=%.9g rad/s\n",
                   (i+1)/60,state.pos[2],state.vel[0],state.omega[2]);
    }
    return 0;
}
