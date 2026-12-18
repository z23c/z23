/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmotionwarp/zmotionwarp.h"
#include <stdio.h>

int main(void)
{
    zmw_block storage;
    zmw_db db;
    zmw_metric metric = {0};
    for (int i = 0; i < ZMW_DIM; ++i)
        metric.inverse_sigma.v[i] = metric.weight.v[i] = 1;
    zmw_features idle = {0}, step = {{0.2,0,1,0,0.4,0,1,0,0.6,0,1,0}};
    zmw_match match;
    if (!zmw_init(&db,&storage,1,&metric) || !zmw_append(&db,&idle) ||
        !zmw_append(&db,&step) || !zmw_search(&db,&step,&match))
        return 1;
    zmw_pose a = {.position={0,0.1,0}, .rotation={1,0,0,0}};
    zmw_pose b = {.rotation={1,0,0,0}}, pose;
    zmw_root start = {0}, end = {{0.6,0,0},0}, goal = {{1,0,1},0.785};
    zmw_root impact;
    if (!zmw_blend(&a,&b,&b,12,0.6,&pose) ||
        !zmw_warp(&start,&end,&goal,&end,1,&impact))
        return 1;
    printf("pose %zu, height %.6f, impact (%.2f, %.2f), yaw %.3f\n",
           match.index, pose.position.y, impact.position.x, impact.position.z, impact.yaw);
    return 0;
}
