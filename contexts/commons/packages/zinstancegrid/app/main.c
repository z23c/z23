/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "qualification.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static qualification_storage storage;
    const uint32_t totals[] = {100000, 1000000, 10000000};
    for (unsigned i = 0; i < sizeof totals / sizeof *totals; ++i) {
        zigrid grid;
        zigrid_stats stats;
        zins_output out = frame_output(&storage);
        zigrid_view view = camera_view(1);
        uint32_t resident;
        if (!world_open(&grid, &storage, totals[i]) ||
            !stream_local(&grid, &storage, view.origin, &resident) ||
            zigrid_frame(&grid, &view, qualification_geometry, &out, &stats) ||
            !counts_match(stats, &out, totals[i], resident)) {
            fprintf(stderr, "Qualification failed for %" PRIu32 " authored instances\n", totals[i]);
            return 1;
        }
        printf("authored=%" PRIu64 " resident=%" PRIu32 " visible=%" PRIu32
               " cells_tested=%" PRIu32 " cells_culled=%" PRIu32 " cells_visible=%" PRIu32
               " draw_batches=%" PRIu32 "\n",
               stats.authored_total, stats.resident_count, stats.visible_count, stats.cells_tested,
               stats.cells_culled, stats.cells_visible, stats.draw_batches);
    }
    return 0;
}
