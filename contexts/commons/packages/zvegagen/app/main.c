/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvegagen/zvegagen.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { N = 8, CAP = 64, STRIDE = 24, ROWS = 24 };

int main(void)
{
    struct zvg_species sp;
    struct zvg_request req;
    struct zvg_instance out[CAP];
    struct zvg_report rep;
    struct zvg_wind wind;
    struct zvg_bend bend;
    float height[N * N], ny[N * N], moist[N * N];
    uint16_t biome[N * N];
    uint32_t head[STRIDE * ROWS], next[CAP];
    uint32_t i;
    memset(&sp, 0, sizeof sp);
    sp.kind = ZVG_KIND_TREE;
    sp.alt_min = 0.f;
    sp.alt_max = 30.f;
    sp.slope_max_deg = 45.f;
    sp.moisture_lo = 0.f;
    sp.moisture_hi = 1.f;
    sp.moisture_weight = 1.f;
    sp.biome_mask = 1u;
    sp.clearance = 1.5f;
    sp.scale_min = 0.9f;
    sp.scale_max = 1.2f;
    sp.yaw_amp = 0.5f;
    sp.tilt_amp = 0.1f;
    sp.stiffness = 0.8f;
    sp.lod_fade = 40.f;
    sp.density = 1.f;
    for (i = 0; i < N * N; i++) {
        height[i] = 4.f;
        ny[i] = 1.f;
        moist[i] = 0.5f;
        biome[i] = 0u;
    }
    memset(&req, 0, sizeof req);
    req.seed = 11u;
    req.species = &sp;
    req.species_count = 1u;
    req.tile.width = N;
    req.tile.depth = N;
    req.tile.spacing = 1.f;
    req.tile.sea_level = 0.f;
    req.tile.height = height;
    req.tile.normal_y = ny;
    req.tile.moisture = moist;
    req.tile.biome = biome;
    req.grid.head = head;
    req.grid.next = next;
    req.grid.stride = STRIDE;
    req.grid.rows = ROWS;
    req.grid.slot_cap = CAP;
    if (zvg_scatter(&req, out, CAP, &rep) != ZVG_OK) return 1;
    memset(&wind, 0, sizeof wind);
    wind.dir_x = 1.f;
    wind.gust = 1.f;
    if (rep.count > 0u && zvg_wind_bend(&out[0], &wind, &bend) != ZVG_OK) return 1;
    printf("%u %u %016" PRIx64 "\n", rep.count, rep.by_kind[ZVG_KIND_TREE],
           rep.digest);
    return rep.count > 0u ? 0 : 1;
}
