/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcrowdsim/zcrowdsim.h"
#include <stdio.h>

int main(void)
{
    zcrowdsim_agent agents[] = {
        {{-4,0}, {1,0}, {1,0}, 0.25, 1},
        {{4,0}, {-1,0}, {-1,0}, 0.25, 1}
    };
    zcrowdsim_vec next[2];
    zcrowdsim_plane planes[2];
    zcrowdsim_workspace work = {next, 2, planes, 2};
    zcrowdsim_config config = {0.05, 5, 12};
    zcrowdsim_stats stats;
    if (!zcrowdsim_run(agents, 2, NULL, 0, config, 160, work, &stats)) return 1;
    printf("After %zu steps, x positions %.3f and %.3f, minimum gap %.9f\n",
           stats.completed, agents[0].position.x, agents[1].position.x,
           stats.min_clearance);
    return 0;
}
