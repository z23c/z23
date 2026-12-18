/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Plan a small job, deliver the results backwards as a stand-in fleet would,
 * merge them, then break a wall and report what has to be rebaked.
 */
#include "zbake/zbake.h"

#include <stdio.h>

enum { SIDE = 32, TILE = 8, TILES = 16, UNITS = TILES * 2,
       ELEMS = SIDE * SIDE * 2 };

static struct zbk_unit units[UNITS];
static float staged_rgb[ELEMS * 3], out_rgb[SIDE * SIDE * 3];
static uint32_t staged_counts[ELEMS], out_counts[SIDE * SIDE];
static uint8_t admitted[UNITS];

static int deliver(struct zbk_bake *bake, const struct zbk_unit *u)
{
    float rgb[TILE * TILE * 3];
    uint32_t counts[TILE * TILE];
    for (uint32_t e = 0; e < u->elements; ++e) {
        counts[e] = u->sample_count;
        for (int c = 0; c < 3; ++c)
            rgb[e * 3 + c] = 0.25f * (float)(c + 1) * (float)u->sample_count;
    }
    struct zbk_result r = {.integrator_ver = bake->job.integrator_ver,
                           .sample_start = u->sample_start,
                           .sample_count = u->sample_count,
                           .elements = u->elements,
                           .rgb_sum = rgb,
                           .sample_counts = counts};
    for (int i = 0; i < ZBK_HASH_LEN; ++i) {
        r.world_root[i] = bake->job.world_root[i];
        r.light_cfg_hash[i] = bake->job.light_cfg_hash[i];
        r.unit_id[i] = u->unit_id[i];
    }
    return zbk_admit(bake, &r) == ZBK_OK;
}

static int bake_all(void)
{
    const struct zbk_job job = {.world_root = {1}, .light_cfg_hash = {2},
                                .integrator_ver = 1, .atlas_w = SIDE,
                                .atlas_h = SIDE, .tile_size = TILE,
                                .total_samples = 64, .spp_per_chunk = 32};
    size_t n = 0, elements = 0;
    struct zbk_bake bake;
    const struct zbk_storage store = {staged_rgb, ELEMS * 3, staged_counts,
                                      ELEMS,      admitted,  UNITS};
    if (zbk_plan(&job, units, UNITS, &n, &elements) != ZBK_OK ||
        zbk_bake_init(&bake, &job, units, n, &store) != ZBK_OK)
        return 0;
    for (size_t i = n; i-- > 0;)
        if (!deliver(&bake, &units[i]))
            return 0;
    const struct zbk_output out = {out_rgb, SIDE * SIDE * 3, out_counts,
                                   SIDE * SIDE};
    uint8_t digest[ZBK_HASH_LEN];
    if (zbk_resolve(&bake, &out) != ZBK_OK ||
        zbk_digest(&bake, &out, digest) != ZBK_OK)
        return 0;
    printf("units=%zu texels=%d rgb0=%.3f,%.3f,%.3f digest=", n, SIDE * SIDE,
           (double)out_rgb[0], (double)out_rgb[1], (double)out_rgb[2]);
    for (int i = 0; i < 8; ++i)
        printf("%02x", digest[i]);
    printf("\n");
    return 1;
}

static int break_wall(void)
{
    struct zbk_aabb tiles[TILES];
    for (int i = 0; i < TILES; ++i) {
        float x = (float)(i % 4) * 4.0f, z = (float)(i / 4) * 4.0f;
        tiles[i] = (struct zbk_aabb){{x, 0, z}, {x + 3.9f, 3, z + 3.9f}};
    }
    const struct zbk_dep wall = {ZBK_SRC_GEOMETRY, 1,
                                 {{0, 0, 0}, {0.5f, 3, 0.5f}}};
    const struct zbk_tracker t = {&wall, 1, tiles, TILES, 5.0f, 1};
    const struct zbk_change broke = {.kind = ZBK_SRC_GEOMETRY, .id = 1};
    uint8_t dirty[TILES];
    struct zbk_inval info;
    if (zbk_invalidate(&t, &broke, 1, dirty, &info) != ZBK_OK)
        return 0;
    printf("broken wall: rebake %zu of %d tiles\n", info.dirty_count, TILES);
    return 1;
}

int main(void)
{
    return bake_all() && break_wall() ? 0 : 1;
}
