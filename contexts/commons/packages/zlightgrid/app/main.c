/* SPDX-License-Identifier: Apache-2.0 */
#include <inttypes.h>
#include <stdio.h>
#include <zlightgrid/zlightgrid.h>

int main(void) {
    zlg_grid grid;
    zlg_cell cells[64];
    uint32_t ids[64];
    zlg_view view = {4, 4, 4, 1, 16, 1, 1};
    zlg_light lamp = {
        .type = ZLG_POINT, .position = {0, 0, 4}, .range = 3, .softening = 0.1, .lumens = 800};
    if (!zlg_build(&grid, view, cells, 64, 1) || !zlg_assign(&grid, &lamp, 1, ids, 64))
        return 1;
    zlg_vec probe = {0, 0, 5};
    const zlg_cell *cell = zlg_lookup(&grid, probe);
    if (!cell || cell->count != 1)
        return 1;
    zlg_sample sample;
    if (!zlg_evaluate(&lamp, probe, (zlg_vec){0, 0, -1}, 0.5, &sample))
        return 1;
    printf("%zu entries, %.6f lux, grid %016" PRIx64 "\n", grid.used, sample.illuminance,
           zlg_digest(&grid));
    return 0;
}
