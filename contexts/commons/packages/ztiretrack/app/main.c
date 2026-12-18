/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztiretrack/ztiretrack.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zttk_config cfg;
    struct zttk_world world;
    if (zttk_default_config(&cfg) != ZCONTRACT_OK ||
        zttk_init(&world, &cfg) != ZCONTRACT_OK) {
        return 1;
    }

    for (int step = 0; step < 12; ++step) {
        double z = -1.2 * (double)step;
        double ts = 0.25 * (double)step;
        struct zttk_axle_stamp front = {
            .x = 0.0, .z = z, .heading_rad = 0.0, .speed_mps = 4.8,
            .track_width_m = 0.34, .axle_half_span_m = 1.08,
            .snow_depth_m = 0.24, .normal_load_n = 54000.0, .timestamp_s = ts,
            .axle_index = 0, .wheel_config = ZTTK_WHEEL_SINGLE,
            .tread = ZTTK_TREAD_WINTER_SIPE
        };
        struct zttk_axle_stamp rear = {
            .x = 0.0, .z = z + 4.2, .heading_rad = 0.0, .speed_mps = 4.8,
            .track_width_m = 0.32, .axle_half_span_m = 1.05,
            .snow_depth_m = 0.24, .normal_load_n = 112000.0, .timestamp_s = ts,
            .axle_index = 1, .wheel_config = ZTTK_WHEEL_TANDEM_DUAL,
            .tread = ZTTK_TREAD_CHAINS
        };
        uint32_t added = 0;
        if (zttk_record_axle(&world, &front, &added) != ZCONTRACT_OK ||
            zttk_record_axle(&world, &rear, &added) != ZCONTRACT_OK) {
            return 1;
        }
    }

    struct zttk_query_result q;
    if (zttk_query(&world, 1.08, -6.0, &q) != ZCONTRACT_OK) return 1;

    struct zttk_decal_vertex verts[1024];
    uint32_t indices[1536];
    struct zttk_decal_strip strip;
    if (zttk_build_decal_strip(&world, 0.0, -6.0, 20.0, verts, 1024, indices, 1536, &strip) != ZCONTRACT_OK) {
        return 1;
    }

    uint64_t digest = 0;
    if (zttk_world_digest(&world, &digest) != ZCONTRACT_OK) return 1;

    printf("ztiretrack cells=%u total_quads=%" PRIu64 " rut_depth=%.4fm compaction=%.3f crr=%.4f tread=%s\n"
           "decals quads=%u verts=%u indices=%u digest=%016" PRIx64 "\n",
           world.active_cells, world.total_quads_recorded, q.rut_depth_m,
           q.compaction, q.rolling_resistance_coeff, zttk_tread_name(q.dominant_tread),
           strip.quad_count, strip.vertex_count, strip.index_count, digest);
    return 0;
}
