/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zstreetlight/zstreetlight.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zstl_downtown_spec spec;
    struct zstl_network net;
    if (zstl_default_downtown_spec(&spec) != ZCONTRACT_OK ||
        zstl_network_generate_downtown(&net, &spec) != ZCONTRACT_OK) {
        return 1;
    }

    const float query_pos[3] = { 0.0f, 1.8f, 0.0f };
    const float cam_pos[3] = { 0.0f, 2.4f, 12.0f };
    const struct zstl_weather_opt storm = {
        .snowfall_density = 0.75f,
        .fog_density = 0.35f,
        .road_wetness = 0.85f,
        .road_roughness = 0.14f,
        .night_factor = 1.0f
    };

    struct zstl_gpu_light lights[8];
    uint32_t count = 0;
    if (zstl_query_nearest_gpu(&net, query_pos, cam_pos, 45.0f, &storm, 8u, lights, &count) != ZCONTRACT_OK) {
        return 1;
    }

    uint64_t digest = 0;
    if (zstl_network_digest(&net, &digest) != ZCONTRACT_OK) return 1;

    printf("zstreetlight poles=%u active=%u query_top_k=%u\n", net.count, net.active_count, count);
    if (count > 0u) {
        printf("nearest pos=(%.1f,%.1f,%.1f) intensity=%.0fcd halo_r=%.2fm halo_i=%.2f streak=%.2f\n",
               lights[0].pos_range[0], lights[0].pos_range[1], lights[0].pos_range[2],
               lights[0].color_intensity[3], lights[0].halo_streak[0],
               lights[0].halo_streak[1], lights[0].halo_streak[2]);
    }
    printf("digest=%016" PRIx64 "\n", digest);
    return 0;
}
