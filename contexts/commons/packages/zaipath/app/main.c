/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zaipath/zaipath.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const uint8_t cells[] = {
        1,1,1,1,1,1,1,
        1,1,0,0,0,1,1,
        1,1,0,1,0,1,1,
        1,1,0,1,0,1,1,
        1,1,1,1,1,1,1
    };
    const struct zap_grid grid = {7, 5, cells, true};
    const struct zap_coord start = {3, 2}, goals[] = {{3, 0}, {6, 0}};
    struct zap_coord path[35];
    struct zap_result res;
    uint32_t field[35], n;
    if (!zap_dijkstra_field(&grid, goals, 2, field) ||
        !zap_astar(&grid, start, goals[0], path, 35, &res) || !res.found ||
        !zap_smooth_path(&grid, path, res.path_len, path, 35, &n)) {
        fputs("Could not plan the route.\n", stderr);
        return 1;
    }
    printf("Nearest goal cost %" PRIu32 ", first goal cost %" PRIu32
           ", expanded %" PRIu32 "\n", field[start.y * grid.width + start.x],
           res.total_cost, res.nodes_expanded);
    printf("%" PRIu32 " cells simplified to %" PRIu32 " waypoints\n", res.path_len, n);
    for (uint32_t i = 0; i < n; ++i)
        printf("(%u,%u)%s", (unsigned)path[i].x, (unsigned)path[i].y,
               i + 1 == n ? "\n" : " -> ");
    return 0;
}
