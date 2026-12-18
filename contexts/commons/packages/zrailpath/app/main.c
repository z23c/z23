/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zrailpath/zrailpath.h"
#include <stdio.h>

int main(void)
{
    const zs_vec points[] = {{0, 0, 0}, {400, 0, 0}};
    zrp_segment_spec line = {{.points = points, .count = 2}, 32, 0, 0, 4};
    zrp_train_spec car = {.cars = {{14, 9}}, .car_count = 1, .mass_kg = 35000,
                          .traction_n = 42000, .davis_a = 550, .davis_b = 18, .davis_c = 4,
                          .service_mps2 = 1.2, .emergency_mps2 = 2};
    zrp_network network;
    size_t segment, parked, moving;
    if (zrp_init(&network) != ZCONTRACT_OK ||
        zrp_add_segment(&network, line, &segment) != ZCONTRACT_OK ||
        zrp_place(&network, car, (zrp_location){segment, 240}, &parked) != ZCONTRACT_OK ||
        zrp_place(&network, car, (zrp_location){segment, 30}, &moving) != ZCONTRACT_OK)
        return 1;
    zrp_aspect aspect;
    if (zrp_signal(&network, segment, 1, ZRP_FORWARD, &aspect) != ZCONTRACT_OK ||
        aspect != ZRP_YELLOW)
        return 1;
    for (unsigned tick = 0; tick < 700; ++tick) {
        if (zrp_step(&network, moving, (zrp_controls){.throttle = 1}, 0.1) != ZCONTRACT_OK)
            return 1;
        const zrp_train *t = &network.trains[moving];
        if (t->head.s >= 200) return 1;
        if (t->atp && t->velocity_mps == 0) {
            printf("Approach signal yellow. Train stopped at %.2f m before the 200 m boundary.\n",
                   t->head.s);
            return 0;
        }
    }
    return 1;
}
