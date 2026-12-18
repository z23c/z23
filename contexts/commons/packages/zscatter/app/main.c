/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zscatter/zscatter.h"

#include <stdio.h>

enum { LAYERS = 4, CAPACITY = 256, FULL_CAPACITY = 4096 };

static const zsc_layer layers[LAYERS] = {
    {0, 10, 4, 0, 50, 0, 30, 0, 1, 0, .8, 1.2, .2, false},
    {1, 7, 2, 0, 50, 0, 50, 0, 1, 0, .7, 1.5, 1, false},
    {2, 4, 1, 0, 50, 0, 40, .4, 1, 0, .8, 1.1, .8, false},
    {3, 2, 0, 0, 50, 0, 60, .1, 1, 0, .7, 1.2, 1, false}
};

static bool meadow(double x, double z, zsc_surface *out, void *ctx)
{
    (void)ctx;
    *out = (zsc_surface){
        .height_y = 20,
        .slope_deg = 12,
        .moisture = .65,
        .water_depth = z >= 485 && z < 510 ? 1 : 0,
        .exclusion_mask = x >= 295 && x < 305 ? 1u : 0u,
        .normal = {0, .98, .2}
    };
    return true;
}

int main(void)
{
    static zsc_instance out[FULL_CAPACITY], scratch[FULL_CAPACITY];
    size_t by_species[LAYERS] = {0}, total = 0, written = 0, capped = 0;
    zsc_tile tile = {0, 0, 100, UINT64_C(8206), layers, LAYERS, meadow, NULL};
    for (tile.tile_z = 0; tile.tile_z < 10; ++tile.tile_z) {
        for (tile.tile_x = 0; tile.tile_x < 10; ++tile.tile_x) {
            zsc_counts full, budget;
            if (zsc_scatter_tile(&tile, out, FULL_CAPACITY, scratch, &full) != ZCONTRACT_OK)
                return 1;
            for (size_t i = 0; i < full.written; ++i) ++by_species[out[i].species_id];
            const enum zcontract_err err = zsc_scatter_tile(&tile, out, CAPACITY,
                                                            scratch, &budget);
            if (err != ZCONTRACT_OK && err != ZCONTRACT_CAPACITY) return 1;
            if (budget.total != full.total) return 1;
            capped += err == ZCONTRACT_CAPACITY;
            written += budget.written;
            total += budget.total;
        }
    }
    printf("1 km2: %zu instances, %zu emitted, %zu tiles capped at %d\n",
           total, written, capped, CAPACITY);
    printf("Trees=%zu boulders=%zu ferns=%zu grass=%zu\n",
           by_species[0], by_species[1], by_species[2], by_species[3]);
    return 0;
}
