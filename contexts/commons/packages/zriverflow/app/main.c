/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>

#include "zriverflow/zriverflow.h"

int main(void)
{
    enum { WIDTH = 3, HEIGHT = 5, COUNT = WIDTH * HEIGHT };
    const double terrain[COUNT] = {
        30, 20, 30,
        29, 16, 29,
        28, 12, 28,
        27,  3, 27,
        26,  2, 26
    };
    zrf_cell cells[COUNT];
    zrf_node nodes[COUNT];
    zrf_reach reaches[COUNT];
    size_t heap[COUNT], order[COUNT];
    double carved[COUNT];
    zrf_grid grid = {terrain, COUNT, WIDTH, HEIGHT, 10.0, 0.001, 1};
    zrf_storage storage = {cells, nodes, reaches, COUNT, COUNT, COUNT, heap, order, COUNT};
    zrf_network network;
    zrf_flow flow;
    if (zrf_build(grid, storage, &network) != ZCONTRACT_OK ||
        zrf_carve_terrain(&network, carved, COUNT) != ZCONTRACT_OK ||
        zrf_sample_flow(&network, 10.0, 25.0, &flow) != ZCONTRACT_OK || !flow.in_channel)
        return 1;
    printf("%zu reaches, depth %.3f m, velocity (%.3f, %.3f) m/s, foam %.3f\n",
           network.reach_count, flow.water_depth, flow.vx, flow.vz, flow.foam_factor);
    return 0;
}
