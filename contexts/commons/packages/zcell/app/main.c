/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Fly east for twelve seconds and report what stays resident. */
#include "zcell/zcell.h"

#include <inttypes.h>
#include <stdio.h>

enum { SLOTS = 256, BATCH = 24 };

static zcell_record records[SLOTS];

/* Stand-in host: unload, then load a few planned cells, instantly. */
static int stream(zcell_world *w, zcell_vec3 p, zcell_vec3 v)
{
    zcell_update_stats stats;
    zcell_candidate plan[BATCH];
    size_t n = 0, evicting = 0;
    if (zcell_update(w, p, v, &stats) != ZCELL_OK)
        return 1;
    for (size_t i = 0; i < w->capacity; ++i)
        if (w->records[i].state == ZCELL_EVICTING &&
            zcell_transition(w, w->records[i].coord, ZCELL_UNLOADED) !=
                ZCELL_OK)
            return 1;
    if (zcell_prefetch_plan(w, p, v, plan, BATCH, &n) != ZCELL_OK)
        return 1;
    for (size_t i = 0; i < n; ++i) {
        int status = zcell_admit(w, plan[i].coord, 1u << 20);
        if (status == ZCELL_ERR_BUDGET) {
            (void)zcell_make_room(w, p, 1u << 20, plan[i].distance, &evicting);
            continue; /* admitted on a later tick, after the unload */
        }
        if (status != ZCELL_OK ||
            zcell_transition(w, plan[i].coord, ZCELL_RESIDENT) != ZCELL_OK)
            return 1;
    }
    return 0;
}

int main(void)
{
    static const zcell_config config = {
        .cell_size = 100.0, .active_radius = 100.0, .load_radius = 250.0,
        .unload_radius = 350.0, .prefetch_lead = 600.0,
        .lookahead_seconds = 4.0, .max_budget_bytes = 128u << 20
    };
    zcell_world world;
    if (zcell_world_init(&world, &config, records, SLOTS) != ZCELL_OK)
        return 1;
    zcell_vec3 v = {150.0, 0.0, 0.0};
    for (int second = 0; second <= 12; ++second) {
        zcell_vec3 p = {1.0e7 + 150.0 * second, 50.0, 50.0};
        if (stream(&world, p, v))
            return 1;
        printf("t=%2d x=%.0f resident=%" PRIu64 " MiB\n", second, p.x,
               world.resident_bytes >> 20);
    }
    return 0;
}
