/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* zhlod demo: build a 16-actor town, then select the active draw set at
 * four camera distances and report draw calls and the exact reduction. */
#include "zhlod/zhlod.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>

#define TOWN_ACTORS 16u
#define DRAW_CAP    (ZHLOD_MAX_ACTORS + ZHLOD_MAX_CLUSTERS)
#define FNV_BASIS   UINT64_C(14695981039346656037)

/* A 2048-building city: tree draw-call collapse seen from above. */
#define CITY_ITEMS 2048u

static int city_flyover(void)
{
    static zhlod_actor items[CITY_ITEMS];
    static uint32_t order[CITY_ITEMS];
    static zhlod_node nodes[CITY_ITEMS * ZHLOD_TREE_NODES_PER_ITEM];
    static zhlod_draw draws[CITY_ITEMS];
    const zhlod_tree_config cfg = {
        .block_cell = 40.0f, .district_shift = 2u, .skyline_shift = 2u,
        .enter_px = { 120.0f, 400.0f, 200.0f },
        .exit_px = { 96.0f, 320.0f, 160.0f },
        .proxy_bytes = { 4000u, 16000u, 32000u },
        .bytes_per_triangle = 32u
    };
    const float heights[3] = { 5.0f, 700.0f, 50000.0f };
    zhlod_tree tree;
    zhlod_stats st;

    for (uint32_t i = 0; i < CITY_ITEMS; ++i)
        items[i] = (zhlod_actor){ (float)(i % 64u) * 10.0f - 320.0f,
            (float)(i / 64u) * 10.0f - 160.0f, 8.0f, 3.0f, 3.0f, 8.0f,
            120u, 1u };
    if (zhlod_tree_build(&tree, &cfg, items, CITY_ITEMS, order, nodes,
                         CITY_ITEMS * ZHLOD_TREE_NODES_PER_ITEM) != ZHLOD_OK) return 1;
    for (unsigned s = 0; s < 3u; ++s) {
        const zhlod_view view = { { s == 0u ? -450.0f : 0.0f, 0.0f,
                                    heights[s] }, 900.0f };
        if (zhlod_tree_select(&tree, &view, NULL, draws, CITY_ITEMS, &st) !=
            ZHLOD_OK) return 1;
        printf("city altitude=%5.0f m  draws=%u/%u\n", (double)heights[s],
               (unsigned)st.total_draws, (unsigned)st.source_draws);
    }
    return 0;
}

static void make_town(zhlod_actor *a)
{
    for (uint32_t i = 0; i < TOWN_ACTORS; ++i) {
        const float h = 10.0f + (float)(i % 4u) * 5.0f;
        a[i].x = (float)(i % 4u) * 16.0f;
        a[i].y = (float)(i / 4u) * 16.0f;
        a[i].z = h * 0.5f;
        a[i].hx = 3.0f;
        a[i].hy = 3.0f;
        a[i].hz = h * 0.5f;
        a[i].triangles = 120u + i * 8u;
        a[i].draw_calls = 1u;
    }
}

int main(void)
{
    const float stops[4] = { 20.0f, 80.0f, 250.0f, 700.0f };
    zhlod_actor actors[TOWN_ACTORS];
    zhlod_world world;
    zhlod_config cfg;
    zhlod_draw draws[DRAW_CAP];
    zhlod_stats st;
    uint64_t digest = FNV_BASIS;
    const zhlod_cluster *home;

    make_town(actors);
    cfg.tier1_cell = 32.0f;
    cfg.tier2_cell = 128.0f;
    cfg.tier1_screen = 0.12f;
    cfg.tier2_screen = 0.08f;
    cfg.hysteresis = 0.10f;
    cfg.max_tris = 16384u;
    cfg.max_draws = 64u;
    cfg.max_children = 32u;
    if (zhlod_build(&world, &cfg, actors, TOWN_ACTORS) != ZHLOD_OK) return 1;
    printf("zhlod demo: %u actors in %u block proxies, %u district impostor(s)\n",
           (unsigned)world.actor_count, (unsigned)world.tier1_count,
           (unsigned)(world.cluster_count - world.tier1_count));

    home = &world.clusters[0];
    for (unsigned s = 0; s < 4u; ++s) {
        const float cam[3] = { home->center[0] + stops[s], home->center[1],
                               home->center[2] };
        if (zhlod_select(&world, cam, draws, DRAW_CAP, &st) != ZHLOD_OK) return 1;
        digest = zhlod_digest_draws(digest, &st, draws, st.draw_entries);
        printf("d=%4.0f m  actors=%u proxies=%u impostors=%u  draws=%u/%u\n",
               (double)stops[s], (unsigned)st.actor_draws,
               (unsigned)st.proxy_draws, (unsigned)st.impostor_draws,
               (unsigned)st.total_draws, (unsigned)st.source_draws);
    }
    printf("digest=%016" PRIx64 "\n", digest);
    if (city_flyover() != 0) return 1;
    return 0;
}
