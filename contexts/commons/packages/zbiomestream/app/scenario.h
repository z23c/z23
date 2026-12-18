/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBS_SCENARIO_H
#define ZBS_SCENARIO_H

#include "zbiomestream/zbiomestream.h"

#include <string.h>

enum { N = 65, CELLS = 8, SCATTER = 160, TILES = 64, INST = 10240, STRIDE = 68 };

static double g_height[N * N];
static struct zvg_species g_sp[3];
static struct zbs_stream g_stream;
static struct zbs_tile g_tiles[TILES];
static struct zbs_instance g_inst[INST];
static float g_h[CELLS * CELLS], g_ny[CELLS * CELLS], g_moist[CELLS * CELLS];
static uint16_t g_biome[CELLS * CELLS];
static struct zvg_instance g_scatter[SCATTER];
static uint32_t g_head[STRIDE * STRIDE], g_next[SCATTER];
static float g_ix[INST], g_iy[INST], g_iz[INST], g_ir[INST];
static uint32_t g_mesh[INST], g_mat[INST], g_start[TILES + 1];
static zins_sphere g_clusters[TILES];
static zins_geometry g_geo[ZBS_DRAW_BUCKETS];

static void plant(struct zvg_species *s, uint8_t kind, float clear, float alt0, float alt1,
                  float slope, float density)
{
    memset(s, 0, sizeof *s);
    s->kind = kind;
    s->alt_min = alt0;
    s->alt_max = alt1;
    s->slope_max_deg = slope;
    s->moisture_lo = 0.f;
    s->moisture_hi = 1.f;
    s->moisture_weight = 1.f;
    s->biome_mask = 0xffffffffu;
    s->clearance = clear;
    s->scale_min = kind == ZVG_KIND_TREE ? 0.8f : 0.35f;
    s->scale_max = kind == ZVG_KIND_TREE ? 1.4f : 0.9f;
    s->yaw_amp = 3.f;
    s->tilt_amp = 0.2f;
    s->stiffness = 0.25f;
    s->lod_fade = 40.f;
    s->density = density;
}
static void sculpt(void)
{
    size_t i, x, z;
    for (i = 0; i < N * N; i++)
        g_height[i] = 18.0;
    for (z = 0; z <= 4; z++)
        for (x = 0; x <= 4; x++)
            g_height[z * N + x] = 0.0;
    for (z = 16; z <= 20; z++)
        for (x = 16; x <= 20; x++)
            g_height[z * N + x] = 20.0 + (double)(x - 16) * 28.0;
}
static int bind_world(void)
{
    struct zbs_world world = {
        .world_seed = 0x5a42494f23ull,
        .biome = {243, 256.f, 0.f, 0.25f, 0.82f},
        .terrain = {g_height, N * N, N, 16.0},
        .species = g_sp, .species_count = 3,
        .tile_m = 64.f, .spacing_m = 8.f, .sea_level = 5.f, .cells = CELLS,
        .radii = {40.f, 100.f, 150.f, 210.f, 30.f},
        .alpine_height_m = 48.f, .steep_deg = 32.f, .fertility_min = 0.15f
    };
    struct zbs_buffers buf = {
        .tiles = g_tiles, .tile_cap = TILES,
        .instances = g_inst, .instance_cap = INST,
        .height = g_h, .normal_y = g_ny, .moisture = g_moist, .biome = g_biome,
        .cell_cap = CELLS * CELLS, .scatter = g_scatter, .scatter_cap = SCATTER,
        .grid_head = g_head, .grid_next = g_next,
        .grid_stride = STRIDE, .grid_rows = STRIDE, .grid_slots = SCATTER,
        .ix = g_ix, .iy = g_iy, .iz = g_iz, .ir = g_ir,
        .mesh_id = g_mesh, .material_id = g_mat,
        .clusters = g_clusters, .cluster_start = g_start,
        .geometry = g_geo, .mesh_cap = ZBS_MESH_COUNT
    };
    plant(&g_sp[0], ZVG_KIND_TREE, 5.f, 4.f, 42.f, 26.f, 0.35f);
    plant(&g_sp[1], ZVG_KIND_SHRUB, 2.5f, 4.f, 70.f, 40.f, 0.5f);
    plant(&g_sp[2], ZVG_KIND_GRASS, 1.f, 0.f, 120.f, 70.f, 1.f);
    return zbs_stream_bind(&g_stream, &world, &buf);
}

enum scenario_step { START, NEIGHBOR, EVICT, RELOAD, GUST, STEP_COUNT };

static int scenario_update(enum scenario_step step)
{
    static const struct { double x, z, time; } route[STEP_COUNT] = {
        [START] = {160, 160, 1},
        [NEIGHBOR] = {181.21, 138.79, 1},
        [EVICT] = {560, 160, 1},
        [RELOAD] = {160, 160, 1},
        [GUST] = {160, 160, 3.999},
    };
    return zbs_update(&g_stream, route[step].x, 40, route[step].z, route[step].time);
}

#endif
