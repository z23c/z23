/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmissiongraph/zmissiongraph.h"

#include <stdio.h>

int main(void)
{
    zmg_graph mission = {0};
    zmg_checkpoint departure;
    if (!zmg_add_node(&mission, (zmg_node){.node_id = 1, .kind = ZMG_DELIVER,
                                          .target_count = 1, .time_limit_s = 30}) ||
        !zmg_add_node(&mission, (zmg_node){.node_id = 2, .kind = ZMG_INTERACT,
                                          .target_count = 1}) ||
        !zmg_add_edge(&mission, (zmg_edge){1, 2, ZMG_BRANCH_ON_FAIL}) ||
        !zmg_start(&mission) || !zmg_save_checkpoint(&mission, &departure) ||
        !zmg_step(&mission, 30) || !zmg_progress(&mission, 2, 1) ||
        mission.status != ZMG_COMPLETED) {
        fputs("Delivery scenario failed.\n", stderr);
        return 1;
    }
    puts("Delivery recovered after the deadline.");
    if (!zmg_restore_checkpoint(&mission, &departure) ||
        !zmg_progress(&mission, 1, 1) || mission.status != ZMG_COMPLETED) {
        fputs("Delivery retry failed.\n", stderr);
        return 1;
    }
    puts("Delivery completed after restoring the departure checkpoint.");
    return 0;
}
