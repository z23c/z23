/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBS_INTERNAL_H
#define ZBS_INTERNAL_H

#include "zbiomestream/zbiomestream.h"

#include <stddef.h>

struct zbs_plan_item {
    int32_t tx;
    int32_t tz;
    uint32_t detail;
};

struct zbs_plan {
    struct zbs_plan_item item[ZBS_TILE_MAX];
    uint32_t count;
};

struct zbs_snap {
    struct zbs_tile tile[ZBS_TILE_MAX];
    uint32_t count;
    double time;
};

int zbs_num(float x);
int zbs_camera_ok(double x, double y, double z, double time);
int zbs_world_ok(const struct zbs_world *world);
int zbs_buffers_ok(const struct zbs_world *world, const struct zbs_buffers *buffers);

uint64_t zbs_fnv_bytes(uint64_t hash, const void *bytes, size_t size);
uint64_t zbs_fnv_u32(uint64_t hash, uint32_t value);
uint64_t zbs_hash_draw_state(uint64_t hash, const struct zbs_instance *p);
int zbs_fill_tile(struct zbs_stream *stream, int32_t tx, int32_t tz, uint32_t detail,
                  struct zbs_instance *dst, uint32_t cap, struct zbs_tile *tile);

int zbs_plan_ring(struct zbs_stream *stream, double cam_x, double cam_z,
                  struct zbs_plan *plan);
int zbs_commit(struct zbs_stream *stream, const struct zbs_plan *plan);
int zbs_restore(struct zbs_stream *stream, const struct zbs_snap *snap);
int zbs_apply_wind(struct zbs_stream *stream, double time);

#endif
