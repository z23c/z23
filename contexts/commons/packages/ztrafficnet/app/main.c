/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztrafficnet/ztrafficnet.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const ztn_node nodes[] = {{10, 0, 0}, {20, 100, 0}, {30, 200, 0}};
    const ztn_edge edges[] = {
        {1, 10, 20, 100, 20, 2, ZTN_CAR, true, false, 0.0},
        {2, 20, 30, 100, 20, 2, ZTN_CAR, true, false, 0.0},
        {3, 10, 30, 200, 15, 1, ZTN_BUS, true, false, 0.0}
    };
    const ztn_net net = {nodes, 3, edges, 3, nullptr, 0, 1.0};
    ztn_node_work intersections[3];
    ztn_edge_work arrivals[3];
    uint32_t ids[3];
    ztn_route route = {.edge_ids = ids, .capacity = 3};
    ztn_scratch scratch = {intersections, 3, arrivals, 3};
    if (ztn_find_route(&net, 10, 30, ZTN_CAR, scratch, &route) != ZCONTRACT_OK) return 1;
    printf("Travel time %.2f s via", route.travel_time_s);
    for (size_t i = 0; i < route.count; ++i) printf(" %" PRIu32, ids[i]);
    puts("");
    return 0;
}
