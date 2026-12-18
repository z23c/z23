/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBIOMESTREAM_H
#define ZBIOMESTREAM_H

#include "zbiome/zbiome.h"
#include "zinstancing/zinstancing.h"
#include "zterrain/zterrain.h"
#include "zvegagen/zvegagen.h"
#include "zwindfield/zwindfield.h"

#include <stdint.h>

/* Caller-owned ecosystem tiles. No heap use.
 * Ground axes are +X and +Z. Up is +Y.
 * A tile (tx, tz) covers [tx, tx+1) * tile_m by [tz, tz+1) * tile_m.
 * Instances are a pure function of (world_seed, tx, tz, local index).
 * Evicting a tile and generating it again repeats those instances.
 * Value types below are storage the caller owns. Every pointer is borrowed.
 */

enum zbs_status {
    ZBS_OK = 0,
    ZBS_ERR_NULL = 1,
    ZBS_ERR_RANGE = 2,
    ZBS_ERR_CAPACITY = 3,
    ZBS_ERR_ALIAS = 4,
    ZBS_ERR_NAN = 5,
    ZBS_ERR_STATE = 6
};

enum zbs_detail {
    ZBS_DETAIL_EVICTED = 0,
    ZBS_DETAIL_FULL = 1,
    ZBS_DETAIL_MID = 2,
    ZBS_DETAIL_LOW = 3,
    ZBS_DETAIL_IMPOSTOR = 4
};

enum zbs_lod {
    ZBS_LOD_HERO = 0,
    ZBS_LOD_MID = 1,
    ZBS_LOD_LOW = 2,
    ZBS_LOD_IMPOSTOR = 3,
    ZBS_LOD_HIDDEN = 255
};

enum {
    ZBS_TILE_MAX = 64,
    ZBS_MESH_IMPOSTOR = ZVG_KIND_COUNT,
    ZBS_MESH_COUNT = ZBS_MESH_IMPOSTOR + 1,
    ZBS_DRAW_BUCKETS = ZBS_MESH_COUNT * 4
};

struct zbs_radii {
    float full_m;
    float mid_m;
    float low_m;
    float impostor_m;
    float hysteresis_m;
};

struct zbs_world {
    uint64_t world_seed;
    struct zbio_world_cfg biome;
    ztr_grid terrain;
    const struct zvg_species *species;
    uint32_t species_count;
    float tile_m;
    float spacing_m;
    float sea_level;
    uint32_t cells;
    struct zbs_radii radii;
    float alpine_height_m;
    float steep_deg;
    float fertility_min;
};

struct zbs_instance {
    uint64_t uid;
    float x, y, z;
    float yaw;
    float scale;
    float tilt;
    float stiffness;
    float gust_phase;
    float sway_x, sway_y, sway_z;
    uint16_t species;
    uint8_t kind;
    uint8_t lod;
};

struct zbs_tile {
    int32_t tx, tz;
    uint32_t detail;
    uint32_t begin;
    uint32_t count;
    uint32_t tree_count;
    uint32_t shrub_count;
    uint32_t grass_count;
    uint32_t impostor_count;
    uint32_t hero_grass_count;
    uint64_t content;
};

/* Field arrays hold cells*cells samples.
 * Grid head holds grid_stride * grid_rows ids. Grid next holds grid_slots.
 * Draw arrays (ix, iy, iz, ir, mesh_id, material_id) hold instance_cap.
 * cluster_start holds tile_cap + 1 ids. geometry holds mesh_cap * 4 records.
 * mesh_cap is at least ZBS_MESH_COUNT. Pack needs ZBS_DRAW_BUCKETS buckets.
 */
struct zbs_buffers {
    struct zbs_tile *tiles;
    uint32_t tile_cap;
    struct zbs_instance *instances;
    uint32_t instance_cap;
    float *height;
    float *normal_y;
    float *moisture;
    uint16_t *biome;
    uint32_t cell_cap;
    struct zvg_instance *scatter;
    uint32_t scatter_cap;
    uint32_t *grid_head;
    uint32_t *grid_next;
    uint32_t grid_stride;
    uint32_t grid_rows;
    uint32_t grid_slots;
    float *ix, *iy, *iz, *ir;
    uint32_t *mesh_id;
    uint32_t *material_id;
    zins_sphere *clusters;
    uint32_t *cluster_start;
    zins_geometry *geometry;
    uint32_t mesh_cap;
};

struct zbs_stream {
    struct zbs_world world;
    struct zbs_buffers buf;
    uint32_t tile_count;
    uint32_t resident;
    uint32_t instance_used;
    double cam_x, cam_y, cam_z;
    double wind_time;
    zw_gust gust;
};

struct zbs_draw_stats {
    uint32_t full_count;
    uint32_t mid_count;
    uint32_t low_count;
    uint32_t impostor_count;
    uint32_t hero_grass_count;
    uint32_t hero_tree_count;
    uint32_t shrub_count;
    uint32_t visible;
    uint32_t draws;
};

int zbs_stream_bind(struct zbs_stream *stream, const struct zbs_world *world,
                    const struct zbs_buffers *buffers);
int zbs_update(struct zbs_stream *stream, double cam_x, double cam_y, double cam_z,
               double wind_time);
int zbs_pack(struct zbs_stream *stream, const zins_view *view, zins_output *out,
             struct zbs_draw_stats *stats);
const struct zbs_tile *zbs_find_tile(const struct zbs_stream *stream, int32_t tx,
                                     int32_t tz);
uint64_t zbs_digest(const struct zbs_stream *stream);

#endif
